package zarpcore

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	xnet "github.com/xtls/xray-core/common/net"
)

func newWarpSocksClient(port int, timeout time.Duration) *socks.Client {
	local := M.Socksaddr{Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Port: uint16(port)}
	dialer := &N.DefaultDialer{Dialer: net.Dialer{Timeout: timeout}}
	return socks.NewClient(dialer, local, socks.Version5, "", "")
}

func (s *serverSession) dialXrayViaWarp(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
	target := M.ParseSocksaddrHostPort(s.host, uint16(s.port))
	switch dest.Network {
	case xnet.Network_TCP:
		if !s.quic {
			conn, err := s.warp.DialContext(ctx, N.NetworkTCP, target)
			return conn, s.fail(err)
		}
	case xnet.Network_UDP:
		if s.quic {
			conn, err := s.warp.ListenPacket(ctx, target)
			if err != nil {
				return nil, s.fail(err)
			}
			// QUIC needs a stable IP peer. SOCKS5 still resolves the real server name through WARP.
			peer := target.UDPAddr()
			if target.IsDomain() {
				peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(target.Port)}
			}
			packets := &warpQUICPackets{PacketConn: conn, target: target, peer: peer}
			packets.untrack = context.AfterFunc(s.warpCtx, func() { _ = conn.Close() })
			return &xnet.PacketConnWrapper{PacketConn: packets, Dest: peer}, nil
		}
	}
	return nil, s.fail(errors.New("Xray cascade only dials its own server over its own transport"))
}

type warpQUICPackets struct {
	net.PacketConn
	target  M.Socksaddr
	peer    *net.UDPAddr
	untrack func() bool
}

func (c *warpQUICPackets) Close() error {
	c.untrack()
	return c.PacketConn.Close()
}

func (c *warpQUICPackets) ReadFrom(payload []byte) (int, net.Addr, error) {
	frameSize := len(payload) + 3 + M.MaxSocksaddrLength
	frame := buf.NewSize(frameSize)
	defer frame.Release()
	n, _, err := c.PacketConn.ReadFrom(frame.Extend(frameSize))
	if err != nil {
		return 0, nil, err
	}
	return copy(payload, frame.Bytes()[:n]), c.peer, nil
}

func (c *warpQUICPackets) WriteTo(payload []byte, _ net.Addr) (int, error) {
	if _, err := c.PacketConn.WriteTo(payload, c.target); err != nil {
		return 0, err
	}
	return len(payload), nil
}
