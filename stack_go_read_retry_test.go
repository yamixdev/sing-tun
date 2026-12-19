package tun

import (
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type goReadRetryTestIO struct {
	goPlatformIO
	engine       *goEngine
	reads        int
	paused       bool
	timerExpired bool
}

func (o *goReadRetryTestIO) setDeviceReadEnabled(enabled bool) error {
	o.paused = !enabled
	return nil
}

func (o *goReadRetryTestIO) wait(timeout time.Duration, _ []goSocketEvent) (bool, int, error) {
	if o.reads == 2 || timeout < 0 {
		return false, 0, os.ErrClosed
	}
	if o.reads == 0 || !o.paused {
		return true, 0, nil
	}
	time.Sleep(timeout)
	return false, 0, nil
}

func (o *goReadRetryTestIO) readBurst([]goFrame, N.ReadWaitOptions) (int, bool, error) {
	o.reads++
	if o.reads == 1 {
		node := &goWheelNode{expire: func(int64) { o.timerExpired = o.paused }}
		o.engine.wheel.schedule(node, o.engine.coarseTime.Load()+goWheelTick)
		return 0, false, syscall.ENOBUFS
	}
	return 0, true, nil
}

func (o *goReadRetryTestIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {
	return writable
}

func (o *goReadRetryTestIO) releaseReadBuffers() {}

func (o *goReadRetryTestIO) flush() {}

func TestGoEngineReadRetryKeepsTimersRunning(t *testing.T) {
	platformIO := &goReadRetryTestIO{}
	engine := newGoEngine(&Go{logger: logger.NOP(), profile: goCompactProfile}, platformIO, 1)
	platformIO.engine = engine
	engine.run()
	if !platformIO.timerExpired || platformIO.paused || platformIO.reads != 2 {
		t.Fatalf("timer ran with reads paused: %t, paused after retry: %t, read attempts: %d",
			platformIO.timerExpired, platformIO.paused, platformIO.reads)
	}
}
