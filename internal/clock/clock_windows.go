package clock

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	qpc      = kernel32.NewProc("QueryPerformanceCounter")
	qpf      = kernel32.NewProc("QueryPerformanceFrequency")

	// base and baseCount are the same moment on both clocks: every later reading is
	// base plus the counter's ticks since, so values from now subtract on the counter.
	base      time.Time
	baseCount int64
	freq      int64
)

func init() {
	qpf.Call(uintptr(unsafe.Pointer(&freq)))
	baseCount = count()
	base = time.Now()
}

func count() int64 {
	var c int64
	qpc.Call(uintptr(unsafe.Pointer(&c)))
	return c
}

func now() time.Time {
	d := count() - baseCount
	return base.Add(time.Duration(d/freq)*time.Second + time.Duration(d%freq*int64(time.Second)/freq))
}
