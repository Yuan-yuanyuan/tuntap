//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	svcName    = "tuntap"
	svcDisplay = "TunTap Transparent Proxy"
	svcDesc    = "Windows TUN-based transparent proxy — routes traffic via local v2ray/xray proxy"
)

// tuntapService 实现 svc.Handler 接口
type tuntapService struct {
	cfgPath string
}

func (s *tuntapService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())

	// 在 goroutine 里启动代理，避免阻塞 SCM
	done := make(chan error, 1)
	go func() {
		done <- runProxy(ctx, s.cfgPath)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Printf("[svc] service running, config=%s", s.cfgPath)

loop:
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("[svc] proxy exited with error: %v", err)
			}
			break loop
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				log.Printf("[svc] received stop signal")
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				// 等待 runProxy 退出，最多 15 秒
				select {
				case <-done:
				case <-time.After(15 * time.Second):
					log.Printf("[svc] timeout waiting for proxy to stop")
				}
				break loop
			default:
				log.Printf("[svc] unexpected control request: %d", c.Cmd)
			}
		}
	}

	cancel()
	return false, 0
}

// runWindowsService 由 SCM 启动时调用
func runWindowsService() {
	// 服务模式下切换到 exe 所在目录，确保相对路径（config.yaml、wintun.dll）可用
	exePath, err := os.Executable()
	if err == nil {
		os.Chdir(filepath.Dir(exePath))
	}

	cfgPath := "config.yaml"

	if err := svc.Run(svcName, &tuntapService{cfgPath: cfgPath}); err != nil {
		log.Printf("[svc] service failed: %v", err)
	}
}

// installService 注册 Windows 服务
func installService(cfgPath string) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	// 转为绝对路径
	exePath, err = filepath.Abs(exePath)
	if err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	// 检查是否已存在
	s, err := m.OpenService(svcName)
	if err == nil {
		s.Close()
		return fmt.Errorf("service %q already exists, run 'uninstall' first", svcName)
	}

	s, err = m.CreateService(svcName, exePath, mgr.Config{
		DisplayName:      svcDisplay,
		Description:      svcDesc,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true, // 延迟自动启动，等网络就绪
	})
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// 配置失败恢复：崩溃后 1 分钟自动重启
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)

	log.Printf("service %q installed: %s", svcName, exePath)
	return nil
}

// uninstallService 删除 Windows 服务
func uninstallService() error {
	// 先停止
	_ = stopService()

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %q not found: %w", svcName, err)
	}
	defer s.Close()

	return s.Delete()
}

// startService 启动服务
func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %q not found: %w", svcName, err)
	}
	defer s.Close()

	return s.Start()
}

// stopService 停止服务
func stopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %q not found: %w", svcName, err)
	}
	defer s.Close()

	status, err := s.Control(svc.Stop)
	if err != nil {
		return fmt.Errorf("send stop: %w", err)
	}

	timeout := time.Now().Add(15 * time.Second)
	for status.State != svc.Stopped {
		if time.Now().After(timeout) {
			return fmt.Errorf("timeout waiting for service to stop")
		}
		time.Sleep(300 * time.Millisecond)
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("query status: %w", err)
		}
	}
	return nil
}

// statusService 查询服务状态
func statusService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %q not found (not installed?): %w", svcName, err)
	}
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return err
	}

	stateStr := map[svc.State]string{
		svc.Stopped:         "Stopped",
		svc.StartPending:    "StartPending",
		svc.StopPending:     "StopPending",
		svc.Running:         "Running",
		svc.ContinuePending: "ContinuePending",
		svc.PausePending:    "PausePending",
		svc.Paused:          "Paused",
	}[status.State]

	log.Printf("service %q status: %s", svcName, stateStr)
	return nil
}
