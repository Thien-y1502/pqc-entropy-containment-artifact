//go:build ignore

package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	path := "/usr/local/go-instrumented/src/crypto/tls/handshake_server_tls13.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	src := string(raw)
	oldLine := "\t\tmlkemSharedSecret, ciphertext := k.Encapsulate()\n"
	newLines := "\t\tvar mlkemSeed [32]byte\n" +
		"\t\tif _, err := io.ReadFull(c.config.rand(), mlkemSeed[:]); err != nil {\n" +
		"\t\t\tc.sendAlert(alertInternalError)\n" +
		"\t\t\treturn err\n" +
		"\t\t}\n" +
		"\t\tmlkemSharedSecret, ciphertext := k.EncapsulateInternal(&mlkemSeed)\n"
	if count := strings.Count(src, oldLine); count != 1 {
		panic(fmt.Sprintf("expected exactly 1 occurrence of target line, found %d", count))
	}
	updated := strings.Replace(src, oldLine, newLines, 1)
	if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
		panic(err)
	}
}
