//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func init() {
	// 在任何其他初始化之前，用完整路径预加载 wintun.dll
	// 这样 wintun 库后续按名字加载时会直接命中已加载的模块
	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[preload] 获取 exe 路径失败: %v\n", err)
		return
	}
	exeDir := filepath.Dir(exePath)
	dllPath := filepath.Join(exeDir, "wintun.dll")

	// 检查文件是否存在
	if _, err := os.Stat(dllPath); err != nil {
		fmt.Fprintf(os.Stderr, "[preload] wintun.dll 不存在: %s\n", dllPath)
		return
	}

	// 用完整路径加载，绕过搜索路径问题
	handle, err := windows.LoadLibraryEx(dllPath, 0, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[preload] 预加载 wintun.dll 失败: %v\n路径: %s\n", err, dllPath)
		return
	}
	// 不 FreeLibrary，保持加载状态直到进程退出
	_ = handle
	fmt.Fprintf(os.Stderr, "[preload] wintun.dll 预加载成功: %s\n", dllPath)
}
