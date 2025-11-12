package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"log"
	"net"

	ns "go-noise-nx/noise_sv2"

	"github.com/btcsuite/btcd/btcec/v2"
)

func main() {
	addr := ":3333"
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	log.Printf("Go Responder listening on %s", addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(conn)
	}
}

func handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)

	// Authority key for signing
	auth, _ := btcec.NewPrivateKey()
	resp, err := ns.NewResponderAuto(auth)
	if err != nil {
		log.Printf("responder: %v", err)
		return
	}

	// Read Act1 (64 bytes)
	var act1 [ns.EllSwiftEncodingSize]byte
	if _, err := br.Read(act1[:]); err != nil {
		log.Printf("read act1: %v", err)
		return
	}
	log.Printf("Received Act1 (%d bytes)", ns.EllSwiftEncodingSize)

	// Process Act1 -> Act2 + codec
	act2, codec, err := ns.ProcessAct1(resp, act1)
	if err != nil {
		log.Printf("process act1: %v", err)
		return
	}
	if _, err := bw.Write(act2[:]); err != nil {
		log.Printf("write act2: %v", err)
		return
	}
	if err := bw.Flush(); err != nil {
		log.Printf("flush: %v", err)
		return
	}
	log.Printf("Sent Act2 (%d bytes)", ns.InitiatorExpectedHandshakeMessageSize)

	// Read length-prefixed ciphertext from initiator
	var lbuf [2]byte
	if _, err := br.Read(lbuf[:]); err != nil {
		log.Printf("read len: %v", err)
		return
	}
	l := binary.BigEndian.Uint16(lbuf[:])
	buf := make([]byte, int(l))
	if _, err := br.Read(buf); err != nil {
		log.Printf("read msg: %v", err)
		return
	}
	pt, err := codec.Decrypt(buf)
	if err != nil {
		log.Printf("decrypt: %v", err)
		return
	}
	log.Printf("Received: %s", string(pt))

	// Reply "world"
	reply := []byte("world")
	ct, err := codec.Encrypt(reply)
	if err != nil {
		log.Printf("encrypt: %v", err)
		return
	}
	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(ct)))
	if _, err := bw.Write(outLen[:]); err != nil {
		log.Printf("write len: %v", err)
		return
	}
	if _, err := bw.Write(ct); err != nil {
		log.Printf("write msg: %v", err)
		return
	}
	if err := bw.Flush(); err != nil {
		log.Printf("flush: %v", err)
		return
	}
	log.Printf("Replied with encrypted 'world' (%d bytes)", len(ct))
	fmt.Fprintln(conn)
}
