package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const BUFFER_SIZE = 512

// BytePacketBuffer defines a buffer for DNS packet.
type BytePacketBuffer struct {
	buf [BUFFER_SIZE]byte
	pos uint
}

// This gives us a fresh buffer for holding the packet contents, and a field for keeping track of where we are.
func NewBytePacketBuffer() *BytePacketBuffer {
	return &BytePacketBuffer{}
}

// Current position within buffer
func (b *BytePacketBuffer) Pos() uint {
	return b.pos
}

// Step the buffer position forward a specific number of steps
func (b *BytePacketBuffer) Step(steps uint) {
	b.pos += steps
}

// Change the buffer position
func (b *BytePacketBuffer) Seek(pos uint) {
	b.pos = pos
}

// Read a single byte and move the position one step forward
func (b *BytePacketBuffer) Read() (uint8, error) {
	if b.pos >= BUFFER_SIZE {
		return 0, errors.New("end of buffer")
	}

	res := b.buf[b.pos]
	b.pos += 1

	return res, nil
}

// Get a single byte, without changing the buffer position
func (b *BytePacketBuffer) Get(pos uint) (uint8, error) {
	if pos >= BUFFER_SIZE {
		return 0, errors.New("end of buffer")
	}

	return b.buf[pos], nil
}

// Get a range of bytes
func (b *BytePacketBuffer) GetRange(start uint, len uint) ([]byte, error) {
	if start+len >= BUFFER_SIZE {
		return nil, errors.New("end of buffer")
	}
	return b.buf[start : start+len], nil
}

// Read two bytes, stepping two steps forward
func (b *BytePacketBuffer) ReadNBytes(n uint) ([]byte, error) {
	var buf []byte
	for range n {
		bb, err := b.Read()
		if err != nil {
			return nil, err
		}
		buf = append(buf, bb)
	}

	return buf, nil
}

// Read two bytes, stepping two steps forward
func (b *BytePacketBuffer) ReadU16() (uint16, error) {
	bs, err := b.ReadNBytes(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(bs), nil
}

// Read four bytes, stepping four steps forward
func (b *BytePacketBuffer) ReadU32() (uint32, error) {
	bs, err := b.ReadNBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(bs), nil
}

// Read a qname
func (b *BytePacketBuffer) ReadQname(outstr *string) (err error) {
	pos := b.Pos()

	jumped := false
	maxJumps := 5
	jumpsPerformed := 0

	delim := ""
	for {
		if jumpsPerformed > maxJumps {
			return fmt.Errorf("limit of %d jumps exceeded", maxJumps)
		}

		len, err := b.Get(pos)
		if err != nil {
			return err
		}

		if len&0xC0 == 0xC0 {
			if !jumped {
				b.Seek(pos + 2)
			}

			b2, err := b.Get(pos + 1)
			if err != nil {
				return err
			}
			offset := ((uint16(len) ^ 0xC0) << 8) | uint16(b2)
			pos = uint(offset)

			jumped = true
			jumpsPerformed++
			continue
		} else {
			pos++

			if len == 0 {
				break
			}

			*outstr += delim

			strBuffer, err := b.GetRange(pos, uint(len))
			if err != nil {
				return err
			}

			*outstr += strings.ToLower(string(strBuffer))

			delim = "."

			pos += uint(len)
		}
	}

	if !jumped {
		b.Seek(pos)
	}

	return nil
}

func (b *BytePacketBuffer) Write(val uint8) error {
	if b.pos >= BUFFER_SIZE {
		return errors.New("end of buffer")
	}

	b.buf[b.pos] = val
	b.pos += 1

	return nil
}

func (b *BytePacketBuffer) WriteU8(val uint8) error {
	if err := b.Write(val); err != nil {
		return err
	}
	return nil
}

func (b *BytePacketBuffer) WriteU16(val uint16) error {
	if err := b.Write(uint8(val >> 8)); err != nil {
		return err
	}
	if err := b.Write(uint8(val & 0xFF)); err != nil {
		return err
	}
	return nil
}

func (b *BytePacketBuffer) WriteU32(val uint32) error {
	if err := b.Write(uint8((val >> 24) & 0xFF)); err != nil {
		return err
	}
	if err := b.Write(uint8((val >> 16) & 0xFF)); err != nil {
		return err
	}
	if err := b.Write(uint8((val >> 8) & 0xFF)); err != nil {
		return err
	}
	if err := b.Write(uint8((val >> 0) & 0xFF)); err != nil {
		return err
	}
	return nil
}

func (b *BytePacketBuffer) WriteQname(qname string) error {
	for _, label := range strings.Split(qname, ".") {
		l := len(label)
		if l > 0x3F {
			return errors.New("single label exceeds 63 characters of length")
		}

		if err := b.WriteU8(uint8(l)); err != nil {
			return err
		}

		for _, bb := range []byte(label) {
			if err := b.WriteU8(bb); err != nil {
				return err
			}
		}
	}

	return b.WriteU8(0)
}

type ResultCode int

const (
	NOERROR ResultCode = iota
	FORMERR
	SERVFAIL
	NXDOMAIN
	NOTIMP
	REFUSED
)

func ResultCodeFromNum(n uint8) ResultCode {
	switch n {
	case 1:
		return FORMERR
	case 2:
		return SERVFAIL
	case 3:
		return NXDOMAIN
	case 4:
		return NOTIMP
	case 5:
		return REFUSED
	case 0:
		return NOERROR
	default:
		return NOERROR
	}
}

type DnsHeader struct {
	ID                  uint16
	RecursionDesired    bool  // 1 bit
	TruncatedMessage    bool  // 1 bit
	AuthoritativeAnswer bool  // 1 bit
	Opcode              uint8 // 4 bits
	Response            bool  // 1 bit

	Rescode            ResultCode // 4 bits
	CheckingDisabled   bool       // 1 bit
	AuthedData         bool       // 1 bit
	Z                  bool       // 1 bit
	RecursionAvailable bool       // 1 bit

	Questions            uint16 // 16 bits
	Answers              uint16 // 16 bits
	AuthoritativeEntries uint16 // 16 bits
	ResourceEntries      uint16 // 16 bits
}

func NewDnsHeader() DnsHeader {
	return DnsHeader{}
}

func (h *DnsHeader) Read(buffer *BytePacketBuffer) error {
	var err error
	h.ID, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	flags, err := buffer.ReadU16()
	if err != nil {
		return err
	}
	a := uint8(flags >> 8)
	b := uint8(flags & 0xFF)
	h.RecursionDesired = (a & (1 << 0)) > 0
	h.TruncatedMessage = (a & (1 << 1)) > 0
	h.AuthoritativeAnswer = (a & (1 << 2)) > 0
	h.Opcode = (a >> 3) & 0x0F
	h.Response = (a & (1 << 7)) > 0

	h.Rescode = ResultCodeFromNum(b & 0x0F)
	h.CheckingDisabled = (b & (1 << 4)) > 0
	h.AuthedData = (b & (1 << 5)) > 0
	h.Z = (b & (1 << 6)) > 0
	h.RecursionAvailable = (b & (1 << 7)) > 0

	h.Questions, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	h.Answers, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	h.AuthoritativeEntries, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	h.ResourceEntries, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	return nil
}

func (h *DnsHeader) Write(buffer *BytePacketBuffer) error {
	if err := buffer.WriteU16(h.ID); err != nil {
		return err
	}

	var flag1 uint8
	if h.RecursionDesired {
		flag1 |= 1 << 0
	}
	if h.TruncatedMessage {
		flag1 |= 1 << 1
	}
	if h.AuthoritativeAnswer {
		flag1 |= 1 << 2
	}
	flag1 |= h.Opcode << 3
	if h.Response {
		flag1 |= 1 << 7
	}

	if err := buffer.WriteU8(flag1); err != nil {
		return err
	}

	var flag2 uint8
	flag2 |= uint8(h.Rescode)
	if h.CheckingDisabled {
		flag2 |= 1 << 4
	}
	if h.AuthedData {
		flag2 |= 1 << 5
	}
	if h.Z {
		flag2 |= 1 << 6
	}
	if h.RecursionAvailable {
		flag2 |= 1 << 7
	}

	if err := buffer.WriteU8(flag2); err != nil {
		return err
	}

	if err := buffer.WriteU16(h.Questions); err != nil {
		return err
	}

	if err := buffer.WriteU16(h.Answers); err != nil {
		return err
	}

	if err := buffer.WriteU16(h.AuthoritativeEntries); err != nil {
		return err
	}

	if err := buffer.WriteU16(h.ResourceEntries); err != nil {
		return err
	}

	return nil
}

type QueryType uint16

func (qt QueryType) ToNum() uint16 {
	return uint16(qt)
}

func UNKNOWN(n uint16) QueryType {
	return QueryType(n)
}

const A QueryType = 1

func QueryTypeFromNum(num uint16) QueryType {
	switch num {
	case 1:
		return A
	default:
		return UNKNOWN(num)
	}
}

type DnsQuestion struct {
	Name  string
	Qtype QueryType
}

func NewDnsQuestion(name string, qtype QueryType) DnsQuestion {
	return DnsQuestion{Name: name, Qtype: qtype}
}

func (q *DnsQuestion) Read(buffer *BytePacketBuffer) error {
	err := buffer.ReadQname(&q.Name)
	if err != nil {
		return err
	}

	n, err := buffer.ReadU16()
	if err != nil {
		return err
	}
	q.Qtype = QueryTypeFromNum(n)

	_, err = buffer.ReadU16()
	if err != nil {
		return err
	}

	return nil
}

func (q *DnsQuestion) Write(buffer *BytePacketBuffer) error {
	if err := buffer.WriteQname(q.Name); err != nil {
		return err
	}

	typenum := uint16(q.Qtype)
	if err := buffer.WriteU16(typenum); err != nil {
		return err
	}

	return buffer.WriteU16(1)
}

type DnsRecord interface {
	isDnsRecord()
}

type UnknownRecord struct {
	Domain  string
	Qtype   uint16
	DataLen uint16
	TTL     uint32
}

func NewUnknownRecord(domain string, qtype uint16, dataLen uint16, ttl uint32) UnknownRecord {
	return UnknownRecord{Domain: domain, Qtype: qtype, DataLen: dataLen, TTL: ttl}
}

func (UnknownRecord) isDnsRecord() {}

type ARecord struct {
	Domain string
	Addr   net.IP
	TTL    uint32
}

func NewARecord(domain string, addr net.IP, ttl uint32) ARecord {
	return ARecord{Domain: domain, Addr: addr, TTL: ttl}
}

func (ARecord) isDnsRecord() {}

func DnsRecordRead(buffer *BytePacketBuffer) (DnsRecord, error) {
	var domain string
	err := buffer.ReadQname(&domain)
	if err != nil {
		return nil, err
	}

	qtypeNum, err := buffer.ReadU16()
	if err != nil {
		return nil, err
	}
	qtype := QueryTypeFromNum(qtypeNum)

	_, err = buffer.ReadU16()
	if err != nil {
		return nil, err
	}

	ttl, err := buffer.ReadU32()
	if err != nil {
		return nil, err
	}

	dataLen, err := buffer.ReadU16()
	if err != nil {
		return nil, err
	}

	switch qtype {
	case A:
		rawAddr, err := buffer.ReadU32()
		if err != nil {
			return nil, err
		}
		addr := net.IPv4(
			byte(rawAddr>>24&0xFF),
			byte(rawAddr>>16&0xFF),
			byte(rawAddr>>8&0xFF),
			byte(rawAddr>>0&0xFF),
		)

		return NewARecord(domain, addr, ttl), nil
	default:
		buffer.Step(uint(dataLen))
		return NewUnknownRecord(domain, qtypeNum, dataLen, ttl), nil
	}
}

func DnsRecordWrite(record DnsRecord, buffer *BytePacketBuffer) (uint, error) {
	startPos := buffer.Pos()

	switch r := record.(type) {
	case ARecord:
		if err := buffer.WriteQname(r.Domain); err != nil {
			return 0, err
		}
		if err := buffer.WriteU16(A.ToNum()); err != nil {
			return 0, err
		}
		if err := buffer.WriteU16(1); err != nil {
			return 0, err
		}
		if err := buffer.WriteU16(uint16(r.TTL)); err != nil {
			return 0, err
		}
		if err := buffer.WriteU16(4); err != nil {
			return 0, err
		}
		ip := r.Addr.To4()
		if ip == nil {
			return 0, errors.New("invalid IPv4 address")
		}
		for _, octet := range ip {
			if err := buffer.Write(octet); err != nil {
				return 0, err
			}
		}
	case UnknownRecord:
		fmt.Printf("Skipping record: %+v\n", r)
	}

	return buffer.Pos() - startPos, nil
}

type DnsPacket struct {
	Header      DnsHeader
	Questions   []DnsQuestion
	Answers     []DnsRecord
	Authorities []DnsRecord
	Resources   []DnsRecord
}

func DnsPacketFromBuffer(buffer *BytePacketBuffer) (*DnsPacket, error) {
	buffer.Seek(0)
	result := DnsPacket{}

	err := result.Header.Read(buffer)
	if err != nil {
		return nil, err
	}

	for range result.Header.Questions {
		question := NewDnsQuestion("", UNKNOWN(0))
		err = question.Read(buffer)
		if err != nil {
			return nil, err
		}
		result.Questions = append(result.Questions, question)
	}

	for range result.Header.Answers {
		rec, err := DnsRecordRead(buffer)
		if err != nil {
			return nil, err
		}
		result.Answers = append(result.Answers, rec)
	}

	for range result.Header.AuthoritativeEntries {
		rec, err := DnsRecordRead(buffer)
		if err != nil {
			return nil, err
		}
		result.Authorities = append(result.Authorities, rec)
	}

	for range result.Header.ResourceEntries {
		rec, err := DnsRecordRead(buffer)
		if err != nil {
			return nil, err
		}
		result.Resources = append(result.Resources, rec)
	}

	return &result, nil
}

func (p *DnsPacket) Write(buffer *BytePacketBuffer) error {
	p.Header.Questions = uint16(len(p.Questions))
	p.Header.Answers = uint16(len(p.Answers))
	p.Header.AuthoritativeEntries = uint16(len(p.Authorities))
	p.Header.ResourceEntries = uint16(len(p.Resources))

	if err := p.Header.Write(buffer); err != nil {
		return err
	}

	for _, question := range p.Questions {
		if err := question.Write(buffer); err != nil {
			return err
		}
	}

	for _, rec := range p.Answers {
		if _, err := DnsRecordWrite(rec, buffer); err != nil {
			return err
		}
	}

	for _, rec := range p.Authorities {
		if _, err := DnsRecordWrite(rec, buffer); err != nil {
			return err
		}
	}

	for _, rec := range p.Resources {
		if _, err := DnsRecordWrite(rec, buffer); err != nil {
			return err
		}
	}

	return nil
}

func main() {
	// Perform an A query for google.com
	qname := "google.com"
	qtype := A

	// Using googles public DNS server
	server := "8.8.8.8:53"

	// Build our query packet
	packet := DnsPacket{}
	packet.Header.ID = 6666
	packet.Header.Questions = 1
	packet.Header.RecursionDesired = true
	packet.Questions = append(packet.Questions, NewDnsQuestion(qname, qtype))

	// Use our new write method to write the packet to a buffer...
	reqBuffer := NewBytePacketBuffer()
	if err := packet.Write(reqBuffer); err != nil {
		fmt.Println("Error writing packet:", err)
		return
	}

	// Create a UDP connection
	conn, err := net.Dial("udp", server)
	if err != nil {
		fmt.Println("Error creating socket:", err)
		return
	}
	defer conn.Close()

	// ...and send it off to the server:
	if _, err = conn.Write(reqBuffer.buf[:reqBuffer.pos]); err != nil {
		fmt.Println("Error sending query:", err)
		return
	}

	// Prepare to receive response
	resBuffer := NewBytePacketBuffer()
	n, err := conn.Read(resBuffer.buf[:])
	if err != nil {
		fmt.Println("Error receiving response:", err)
		return
	}
	resBuffer.pos = uint(n)

	// Parse the response
	resPacket, err := DnsPacketFromBuffer(resBuffer)
	if err != nil {
		fmt.Println("Error parsing response:", err)
		return
	}

	fmt.Printf("header: %+v\n", resPacket.Header)

	for _, q := range resPacket.Questions {
		fmt.Printf("question: %+v\n", q)
	}
	for _, rec := range resPacket.Answers {
		fmt.Printf("answer: %+v\n", rec)
	}
	for _, rec := range resPacket.Authorities {
		fmt.Printf("authority: %+v\n", rec)
	}
	for _, rec := range resPacket.Resources {
		fmt.Printf("resources: %+v\n", rec)
	}
}
