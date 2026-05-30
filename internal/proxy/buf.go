package proxy

import (
	"bufio"
	"net"
)

// bufReader 包装 net.Conn 为 bufio.Reader，用于读取 HTTP 响应
type bufReader struct {
	net.Conn
	r *bufio.Reader
}

func newBufReader(conn net.Conn) *bufReader {
	return &bufReader{Conn: conn, r: bufio.NewReader(conn)}
}

func (b *bufReader) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
