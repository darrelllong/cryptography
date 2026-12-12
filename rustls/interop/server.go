// A Go crypto/tls server for the interoperability run: answers /N with N
// bytes of the same pattern the `serve` example sends.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

func main() {
	cert := flag.String("cert", "", "certificate chain")
	key := flag.String("key", "", "private key")
	clientCA := flag.String("client-ca", "", "require a client certificate from this CA")
	group := flag.String("group", "", "X25519MLKEM768 or X25519")
	flag.Parse()

	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	config := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	switch *group {
	case "X25519MLKEM768":
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case "X25519":
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if *clientCA != "" {
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			fmt.Println("failed:", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		config.ClientCAs = pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	fmt.Println("listening on", listener.Addr())
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil || size < 0 || size > 1<<30 {
			size = 0
		}
		body := make([]byte, size)
		for i := range body {
			body[i] = byte((7*i + 3) % 251)
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Header().Set("Connection", "close")
		w.Write(body)
	})
	server := &http.Server{Handler: handler, TLSConfig: config}
	server.SetKeepAlivesEnabled(false)
	fmt.Println(server.ServeTLS(listener, "", ""))
}
