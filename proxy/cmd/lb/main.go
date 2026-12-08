// Command lb is a deliberately non-sticky load balancer for ToolWall's scale
// tests: each request goes to a random backend, so a session moves between
// instances on about half its calls. (Strict round-robin is not enough: with
// N clients taking turns and an even number of backends, each client can end
// up pinned to one backend.) Any taint label that does not follow the
// session through shared state shows up as a missed block.
package main

import (
	"flag"
	"hash/fnv"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8099", "address")
	backends := flag.String("backends", "", "comma list of base URLs")
	mode := flag.String("mode", "random", "random | sticky (hash of the ToolWall-Session header)")
	flag.Parse()
	var targets []*url.URL
	for _, b := range strings.Split(*backends, ",") {
		u, err := url.Parse(strings.TrimSpace(b))
		if err != nil || u.Host == "" {
			log.Fatalf("bad backend %q", b)
		}
		targets = append(targets, u)
	}
	tr := &http.Transport{MaxIdleConns: 1000, MaxIdleConnsPerHost: 1000, IdleConnTimeout: 90 * time.Second,
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			i := rand.IntN(len(targets))
			if *mode == "sticky" {
				h := fnv.New32a()
				h.Write([]byte(pr.In.Header.Get("ToolWall-Session")))
				i = int(h.Sum32() % uint32(len(targets)))
			}
			t := targets[i]
			pr.SetURL(t)
			pr.Out.URL.Path = pr.In.URL.Path
		},
		FlushInterval: -1,
	}
	log.Printf("lb %s -> %v", *listen, targets)
	log.Fatal(http.ListenAndServe(*listen, rp))
}
