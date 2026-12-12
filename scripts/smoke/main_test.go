package main

import (
	"bufio"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestStdioColdStartDoesNotExtendLaterRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		defer r.Close()
		defer w.Close()
		go func() {
			time.Sleep(46 * time.Second)
			_, _ = io.WriteString(w, "{\"id\":1,\"result\":{}}\n")
		}()
		scan := bufio.NewScanner(r)
		if response, err := readStdioResponse(scan, "initialize"); err != nil || response["result"] == nil {
			t.Fatalf("slow initialization failed: %v, %v", response, err)
		}
		start := time.Now()
		if _, err := readStdioResponse(scan, "tools/list"); err == nil || time.Since(start) != 20*time.Second {
			t.Fatalf("stalled tools/list returned after %s with %v", time.Since(start), err)
		}
	})
}

func TestStdioStartupStopsOnTimeoutOrExit(t *testing.T) {
	for _, want := range []time.Duration{time.Minute, time.Second} {
		synctest.Test(t, func(t *testing.T) {
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			if want == time.Second {
				time.AfterFunc(time.Second, func() { w.Close() })
			}
			start := time.Now()
			if _, err := readStdioResponse(bufio.NewScanner(r), "initialize"); err == nil || time.Since(start) != want {
				t.Fatalf("startup returned after %s with %v, want failure after %s", time.Since(start), err, want)
			}
		})
	}
}

type unreadyServer struct{}

func (unreadyServer) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
}

func TestHTTPStartupStopsOnTimeoutOrExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{Transport: unreadyServer{}}
		exited := make(chan struct{})
		start := time.Now()
		if err := waitForHTTP(client, "http://localhost/healthz", exited); err == nil || time.Since(start) != time.Minute {
			t.Fatalf("unready server returned after %s with %v", time.Since(start), err)
		}
		start = time.Now()
		time.AfterFunc(time.Second, func() { close(exited) })
		if err := waitForHTTP(client, "http://localhost/healthz", exited); err == nil || time.Since(start) != time.Second {
			t.Fatalf("exited server returned after %s with %v", time.Since(start), err)
		}
	})
}
