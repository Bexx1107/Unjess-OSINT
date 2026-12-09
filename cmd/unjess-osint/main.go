// Command unjess-osint runs the Unjess OSINT harness: a supervised
// open-source intelligence investigation server with its own UI.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Bexx1107/Unjess-OSINT/internal/osint"
	"github.com/Bexx1107/Unjess-OSINT/internal/osintapi"
)

func main() {
	port := flag.Int("port", 9771, "HTTP port")
	host := flag.String("host", "127.0.0.1", "bind address (keep 127.0.0.1: the API passes human decision gates)")
	data := flag.String("data", "", "data directory parent (default: your home directory; cases go in <data>/.unjess-osint)")
	open := flag.Bool("open", false, "open the UI in the default browser")
	flag.Parse()

	home := *data
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			log.Fatalf("cannot find home directory: %v", err)
		}
		home = h
	}
	if err := os.MkdirAll(osint.Root(home), 0o755); err != nil {
		log.Fatalf("cannot create data directory: %v", err)
	}

	srv := osintapi.New(*host, *port, home)
	addr := fmt.Sprintf("http://%s:%d", *host, *port)
	fmt.Printf("Unjess OSINT listening on %s\nCases: %s\n", addr, osint.Root(home))

	go func() {
		if err := srv.Start(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server failed: %v", err)
		}
	}()
	if *open {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(addr)
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}
