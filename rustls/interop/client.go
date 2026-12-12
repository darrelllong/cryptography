// A Go crypto/tls client for the interoperability run: fetch /N from the
// `serve` example and check the body.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
)

func main() {
	addr := flag.String("addr", "", "host:port")
	ca := flag.String("ca", "", "CA file")
	group := flag.String("group", "", "X25519MLKEM768 or X25519")
	cert := flag.String("cert", "", "client certificate")
	key := flag.String("key", "", "client key")
	size := flag.Int("bytes", 1000, "body size to request")
	flag.Parse()

	pem, err := os.ReadFile(*ca)
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	config := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	switch *group {
	case "X25519MLKEM768":
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case "X25519":
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if *cert != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			fmt.Println("failed:", err)
			os.Exit(1)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: false}}
	response, err := client.Get(fmt.Sprintf("https://%s/%d", *addr, *size))
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	if len(body) != *size {
		fmt.Printf("failed: %d bytes, expected %d\n", len(body), *size)
		os.Exit(1)
	}
	for i, b := range body {
		if b != byte((7*i+3)%251) {
			fmt.Printf("failed: body differs at byte %d\n", i)
			os.Exit(1)
		}
	}
	state := response.TLS
	// ConnectionState.CurveID arrived in Go 1.25; Go 1.24 has the hybrid
	// group without it. The server's log names the group either way.
	negotiated := "group not reported"
	if field := reflect.ValueOf(*state).FieldByName("CurveID"); field.IsValid() {
		negotiated = fmt.Sprint(field.Interface())
	}
	fmt.Printf("ok: %s, %s, %d bytes verified\n", tls.CipherSuiteName(state.CipherSuite), negotiated, len(body))
}
