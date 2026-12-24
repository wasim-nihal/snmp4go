package snmp4go

// SNMP-TARGET-MIB and SNMP-NOTIFICATION-MIB (RFC 3413) and
// SNMP-COMMUNITY-MIB (RFC 3584). Notification targets can be
// configured programmatically (AgentConfig.NotifyTargets) or over
// SNMP itself by SETting these tables; NotifyConfigured sends to
// whatever the tables currently select.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ConfiguredTarget is a programmatic notification target. It is
// translated into snmpTargetAddrTable, snmpTargetParamsTable and
// snmpNotifyTable rows at startup.
type ConfiguredTarget struct {
	Name      string // row name; generated if empty
	Network   string // "udp" (default) or "tcp"
	Address   string // host:port
	Version   Version
	Community string // v1/v2c
	UserName  string // v3; must match a configured user
	Inform    bool   // true = inform, false = trap
	Tag       string // notify tag; default "default"
	Timeout   time.Duration
	Retries   int
}

type targetAddrEntry struct {
	name       string
	network    string
	address    string
	timeout    int32 // centiseconds
	retryCount int32
	tagList    string
	params     string
	storage    int32
}

type targetParamsEntry struct {
	name          string
	mpModel       int32 // 0=v1, 1=v2c, 3=v3
	securityModel int32
	securityName  string
	level         SecurityLevel
	storage       int32
}

type notifyEntry struct {
	name    string
	tag     string
	inform  bool
	storage int32
}

type notifyFilterEntry struct {
	profile  string
	subtree  OID
	mask     []byte
	included bool
	storage  int32
}

type targetStore struct {
	mu       sync.RWMutex
	addrs    map[string]*targetAddrEntry
	params   map[string]*targetParamsEntry
	notify   map[string]*notifyEntry
	profiles map[string]string // target addr name -> filter profile name
	filters  map[string]*notifyFilterEntry
}

func newTargetStore() *targetStore {
	return &targetStore{
		addrs:    make(map[string]*targetAddrEntry),
		params:   make(map[string]*targetParamsEntry),
		notify:   make(map[string]*notifyEntry),
		profiles: make(map[string]string),
		filters:  make(map[string]*notifyFilterEntry),
	}
}

func (s *targetStore) addConfigured(t ConfiguredTarget, userLevel SecurityLevel) {
	if t.Name == "" {
		t.Name = fmt.Sprintf("target-%d", len(s.addrs)+1)
	}
	if t.Network == "" {
		t.Network = "udp"
	}
	if t.Tag == "" {
		t.Tag = "default"
	}
	timeout := int32(1500)
	if t.Timeout > 0 {
		timeout = int32(t.Timeout / (10 * time.Millisecond))
	}
	paramsName := t.Name + "-params"
	securityName := t.Community
	securityModel := int32(SecurityModelSNMPv2c)
	if t.Version == Version1 {
		securityModel = SecurityModelSNMPv1
	} else if t.Version == Version3 {
		securityModel = SecurityModelUSM
		securityName = t.UserName
	}
	s.params[paramsName] = &targetParamsEntry{
		name: paramsName, mpModel: int32(t.Version),
		securityModel: securityModel, securityName: securityName,
		level: userLevel, storage: StorageNonVolatile,
	}
	s.addrs[t.Name] = &targetAddrEntry{
		name: t.Name, network: t.Network, address: t.Address,
		timeout: timeout, retryCount: int32(t.Retries),
		tagList: t.Tag, params: paramsName, storage: StorageNonVolatile,
	}
	s.notify[t.Name] = &notifyEntry{
		name: t.Name, tag: t.Tag, inform: t.Inform, storage: StorageNonVolatile,
	}
}

var (
	oidUDPDomain = MustOID("1.3.6.1.6.1.1")
	oidTCPDomain = MustOID("1.3.6.1.6.1.7")
)

func transportDomain(network string) OID {
	if strings.HasPrefix(network, "tcp") {
		return oidTCPDomain
	}
	return oidUDPDomain
}

// encodeTransportAddress renders host:port as SnmpUDPAddress-style
// octets (address + port in network byte order) when the host is an
// IP literal; otherwise it stores the string form.
func encodeTransportAddress(address string) []byte {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return []byte(address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return []byte(address)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return []byte(address)
	}
	b := ip.AsSlice()
	out := append([]byte(nil), b...)
	return append(out, byte(port>>8), byte(port))
}

func decodeTransportAddress(b []byte) (string, error) {
	if len(b) == 6 {
		ip := netip.AddrFrom4([4]byte(b[:4]))
		port := int(b[4])<<8 | int(b[5])
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}
	if len(b) == 18 {
		ip := netip.AddrFrom16([16]byte(b[:16]))
		port := int(b[16])<<8 | int(b[17])
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}
	s := string(b)
	if _, _, err := net.SplitHostPort(s); err != nil {
		return "", fmt.Errorf("cannot decode transport address %q", s)
	}
	return s, nil
}

// NotifyConfigured sends a notification to every target the
// SNMP-NOTIFICATION-MIB tables currently select, honouring notify
// filter profiles. It returns the joined errors, if any.
func (a *Agent) NotifyConfigured(ctx context.Context, trapOID OID, varbinds ...Varbind) error {
	type job struct {
		target Target
		inform bool
	}
	var jobs []job
	a.targets.mu.RLock()
	for _, notify := range a.targets.notify {
		for _, addr := range a.targets.addrs {
			if !tagListContains(addr.tagList, notify.tag) {
				continue
			}
			params := a.targets.params[addr.params]
			if params == nil {
				continue
			}
			if profile, ok := a.targets.profiles[addr.name]; ok && profile != "" {
				if !a.targets.filterAllowsLocked(profile, trapOID) {
					continue
				}
			}
			target := Target{
				Network: addr.network,
				Address: addr.address,
				Version: Version(params.mpModel),
				Timeout: time.Duration(addr.timeout) * 10 * time.Millisecond,
				Retries: int(addr.retryCount),
			}
			if target.Version == Version3 {
				target.User = a.getUser(params.securityName)
				if target.User == nil {
					continue
				}
			} else {
				target.Community = params.securityName
			}
			jobs = append(jobs, job{target, notify.inform})
		}
	}
	a.targets.mu.RUnlock()

	var errs []error
	for _, j := range jobs {
		if err := a.Notify(ctx, j.target, trapOID, j.inform, varbinds...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func tagListContains(tagList, tag string) bool {
	for _, t := range strings.Fields(tagList) {
		if t == tag {
			return true
		}
	}
	return false
}

func (s *targetStore) filterAllowsLocked(profile string, trapOID OID) bool {
	bestLen := -1
	allowed := false
	any := false
	for _, f := range s.filters {
		if f.profile != profile {
			continue
		}
		any = true
		if !subtreeMatches(f.subtree, f.mask, trapOID) {
			continue
		}
		if len(f.subtree) > bestLen || (len(f.subtree) == bestLen && !f.included) {
			bestLen = len(f.subtree)
			allowed = f.included
		}
	}
	if !any {
		return true
	}
	return allowed
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
