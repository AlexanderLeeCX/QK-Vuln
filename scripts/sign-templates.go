package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	privatePath := filepath.Join(root, "data", "template-signing.key")
	if err := os.MkdirAll(filepath.Dir(privatePath), 0700); err != nil {
		panic(err)
	}
	var private ed25519.PrivateKey
	if _, err := os.Stat(privatePath); os.IsNotExist(err) {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		private = generated
		encoded, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600); err != nil {
			panic(err)
		}
	} else {
		data, err := os.ReadFile(privatePath)
		if err != nil {
			panic(err)
		}
		block, _ := pem.Decode(data)
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			panic(err)
		}
		var ok bool
		private, ok = parsed.(ed25519.PrivateKey)
		if !ok {
			panic("invalid Ed25519 private key")
		}
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		panic("invalid public key")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(root, "templates", "public-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0644); err != nil {
		panic(err)
	}
	templates, err := filepath.Glob(filepath.Join(root, "templates", "approved", "*.yaml"))
	if err != nil {
		panic(err)
	}
	for _, path := range templates {
		content, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		signature := ed25519.Sign(private, content)
		if !ed25519.Verify(public, content, signature) {
			panic(fmt.Sprintf("signature verification failed for %s", path))
		}
		if err := os.WriteFile(path+".sig", signature, 0644); err != nil {
			panic(err)
		}
	}
}
