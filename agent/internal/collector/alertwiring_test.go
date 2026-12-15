// Copyright (C) 2026 Threat Tape LLC
// SPDX-License-Identifier: GPL-3.0-or-later

package collector

// Tests for issue #19 (alert wiring): every alert path must notify, "always
// allow" must silence the exact thing the collector checks, and one network
// event must resolve to one image string. Windows-only pieces (the real toast,
// ETW, the service table) are not exercised here; everything below is
// platform-neutral and runs on replay traces or in-package calls.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/threattape/nitewatch/agent/internal/api"
	"github.com/threattape/nitewatch/agent/internal/autostart"
	"github.com/threattape/nitewatch/agent/internal/detect"
	"github.com/threattape/nitewatch/agent/internal/event"
	"github.com/threattape/nitewatch/agent/internal/intel"
	"github.com/threattape/nitewatch/agent/internal/ledger"
	"github.com/threattape/nitewatch/agent/internal/notify"
	"github.com/threattape/nitewatch/agent/internal/rules"
	"github.com/threattape/nitewatch/agent/internal/source"
)

type recNotifier struct {
	mu    sync.Mutex
	calls []notify.Alert
}

func (r *recNotifier) Notify(a notify.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, a)
	return nil
}

func (r *recNotifier) snapshot() []notify.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]notify.Alert(nil), r.calls...)
}

func engineWithFeed(t *testing.T, feedList string) *detect.Engine {
	t.Helper()
	var packs []*rules.Pack
	for _, f := range []string{"ransomware.yaml", "credentials.yaml", "c2.yaml", "persistence.yaml"} {
		data, err := os.ReadFile(filepath.Join("../../rules", f))
		if err != nil {
			t.Fatal(err)
		}
		p, err := rules.LoadPack(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		packs = append(packs, p)
	}
	store := intel.New()
	err := store.LoadList(strings.NewReader(feedList), intel.Source{
		Name: "test-feed", Kind: intel.KindIP, Confidence: intel.Malicious, Reason: "a test feed entry",
	})
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(rules.NewSet(packs...), store)
}

func openLedger(t *testing.T) *ledger.DB {
	t.Helper()
	led, err := ledger.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { led.Close() })
	return led
}

// allowViaAPI performs the dashboard's "Always allow" for one alert, against
// the same suppressor the collector consults, exactly as the UI does.
func allowViaAPI(t *testing.T, led *ledger.DB, c *Collector, alertID int64) {
	t.Helper()
	srv := api.New(led).WithSuppressor(c.Suppressor())
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/alerts/allow?id=%d", alertID), strings.NewReader("{}"))
	req.Host = "127.0.0.1:8973"
	req.Header.Set("X-NiteWatch", "1")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("allow alert %d: status %d: %s", alertID, rr.Code, rr.Body.String())
	}
}

func alertsFor(t *testing.T, led *ledger.DB, ruleID string) []ledger.Alert {
	t.Helper()
	all, err := led.RecentAlerts(100)
	if err != nil {
		t.Fatal(err)
	}
	var out []ledger.Alert
	for _, a := range all {
		if a.RuleID == ruleID {
			out = append(out, a)
		}
	}
	return out
}

// R-03: a feed-flagged connection is the product's headline alert and must
// reach the notifier, not only the dashboard.
func TestFeedFlaggedConnectionAlertIsDelivered(t *testing.T) {
	led := openLedger(t)
	src, err := source.NewReplaySource("../../testdata/traces/malicious.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	fake := &recNotifier{}
	c := NewWithOptions(src, led, Options{
		Detect: engineWithFeed(t, "185.4.3.2\n"),
		Notify: notify.NewGate(fake),
	})
	c.localNets = localNetsForTest(t, "192.168.1.0/24")
	if err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := alertsFor(t, led, "c2-feed-flagged-connection"); len(got) != 1 {
		t.Fatalf("precondition: want 1 feed-flagged alert in the ledger, got %d", len(got))
	}
	var critical []notify.Alert
	for _, a := range fake.snapshot() {
		if a.Severity == "critical" {
			critical = append(critical, a)
		}
	}
	if len(critical) != 1 {
		t.Fatalf("want exactly 1 critical notification for the feed-flagged connection, got %d (all calls: %+v)",
			len(critical), fake.snapshot())
	}
	if !strings.Contains(critical[0].Title, "invoice.exe") {
		t.Errorf("notification should name the program, got title %q", critical[0].Title)
	}
}

// R-03/R-11: one sink. The three inline RecordAlert/Deliver blocks must be one.
func TestCollectorHasOneAlertSink(t *testing.T) {
	b, err := os.ReadFile("collector.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if n := strings.Count(src, "RecordAlert("); n != 1 {
		t.Errorf("collector.go has %d RecordAlert( call sites, want 1 (single alert sink)", n)
	}
	if n := strings.Count(src, "Notify.Deliver("); n != 1 {
		t.Errorf("collector.go has %d Notify.Deliver( call sites, want 1 (single alert sink)", n)
	}
}

// R-05: "Always allow" on a credential alert must silence the same program the
// next time, even under a new PID (the file-alert anchor is per PID, so ledger
// dedup cannot hide a failure here).
func TestAlwaysAllowSilencesFileAlertForNewPID(t *testing.T) {
	led := openLedger(t)
	c := NewWithOptions(nil, led, Options{Detect: engineWithFeed(t, "")})
	c.localNets = localNetsForTest(t, "192.168.1.0/24")

	img := `C:\Users\k\Downloads\helper.exe`
	read := func(pid uint32, at time.Time) {
		c.ingest(event.NormalizedEvent{Kind: event.KindProcStart, PID: pid, Image: img, Time: at})
		c.ingest(event.NormalizedEvent{
			Kind: event.KindFileRead, PID: pid, Image: img, Time: at.Add(time.Second),
			Path: `C:\Users\k\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		})
	}
	t0 := time.Date(2026, 7, 26, 18, 0, 0, 0, time.UTC)
	read(902, t0)
	first := alertsFor(t, led, "credential-theft")
	if len(first) != 1 {
		t.Fatalf("precondition: want 1 credential-theft alert, got %d", len(first))
	}

	allowViaAPI(t, led, c, first[0].ID)

	read(903, t0.Add(time.Minute))
	if got := alertsFor(t, led, "credential-theft"); len(got) != 1 {
		t.Fatalf("after Always allow, the same program under a new PID raised another alert (%d total)", len(got))
	}
}

// R-05: same for persistence alerts. The second change has a different entry
// name, so its anchor differs and ledger dedup cannot be what hides it.
func TestAlwaysAllowSilencesPersistenceAlert(t *testing.T) {
	led := openLedger(t)
	c := NewWithOptions(nil, led, Options{Detect: engineWithFeed(t, "")})

	change := func(name string) autostart.Change {
		return autostart.Change{Entry: autostart.Entry{
			Kind:     autostart.KindRunKey,
			Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			Name:     name,
			Target:   `"C:\Users\k\AppData\Local\Temp\updater.exe" --silent`,
		}}
	}
	c.reportAutostart(change("Updater"))
	all, err := led.RecentAlerts(50)
	if err != nil {
		t.Fatal(err)
	}
	var persist []ledger.Alert
	for _, a := range all {
		if strings.HasPrefix(a.RuleID, "persist-") {
			persist = append(persist, a)
		}
	}
	if len(persist) == 0 {
		t.Fatal("precondition: expected at least one persistence alert")
	}
	for _, a := range persist {
		allowViaAPI(t, led, c, a.ID)
	}

	c.reportAutostart(change("Updater2"))
	after, _ := led.RecentAlerts(50)
	if len(after) != len(all) {
		t.Fatalf("after Always allow, the same target/location raised %d new alert(s)", len(after)-len(all))
	}
}

// R-09: one image string per network event. A service-hosting process is
// recorded under its label; first-contact must be judged against that same
// label, or every connection from svchost is "new" forever.
func TestServiceHostFirstContactUsesRecordedImageLabel(t *testing.T) {
	led := openLedger(t)
	c := NewWithOptions(nil, led, Options{
		DedupWindow: DedupDisabled,
		ProcessTable: func() ([]ProcInfo, error) {
			return []ProcInfo{
				{PID: 800, PPID: 4, Image: `C:\Windows\System32\services.exe`},
				{PID: 1200, PPID: 800, Image: `C:\Windows\System32\svchost.exe`, Services: []string{"wuauserv"}},
			}, nil
		},
	})
	c.localNets = localNetsForTest(t, "192.168.1.0/24")
	c.seedProcessTable()

	t0 := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	connect := func(at time.Time, srcPort uint16) {
		c.ingest(event.NormalizedEvent{
			Kind: event.KindNetConnect, PID: 1200, Time: at,
			SrcIP: "192.168.1.66", SrcPort: srcPort, RemoteIP: "93.184.216.34", RemotePort: 443, Proto: "TCP",
		})
	}
	connect(t0, 50000)
	if !c.firstContact {
		t.Fatal("precondition: the first connection to a destination is a first contact")
	}
	connect(t0.Add(time.Hour), 50001)
	if c.firstContact {
		rows, _ := led.RecentConnections(5)
		t.Fatalf("second connection from the same service host to the same destination was judged a first contact; ledger rows: %+v", rows)
	}
}

// Review finding: allowing one persistence entry must not silence a different
// payload run through the same launcher in the same location.
func TestAlwaysAllowPersistenceDoesNotCoverOtherPayloadSameLauncher(t *testing.T) {
	led := openLedger(t)
	c := NewWithOptions(nil, led, Options{Detect: engineWithFeed(t, "")})

	change := func(name, args string) autostart.Change {
		return autostart.Change{Entry: autostart.Entry{
			Kind:     autostart.KindRunKey,
			Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			Name:     name,
			Target:   `C:\Users\k\AppData\Local\Temp\rundll32.exe ` + args,
		}}
	}
	countPersist := func() (n int, all []ledger.Alert) {
		all, err := led.RecentAlerts(50)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			if strings.HasPrefix(a.RuleID, "persist-") {
				n++
			}
		}
		return n, all
	}

	c.reportAutostart(change("A", `C:\Users\k\AppData\a.dll,Run`))
	n, all := countPersist()
	if n == 0 {
		t.Fatal("precondition: expected a persistence alert for entry A")
	}
	for _, a := range all {
		if strings.HasPrefix(a.RuleID, "persist-") {
			allowViaAPI(t, led, c, a.ID)
		}
	}

	c.reportAutostart(change("B", `C:\Users\k\AppData\b.dll,Run`))
	if n2, _ := countPersist(); n2 <= n {
		t.Fatalf("allowing entry A silenced entry B (different payload, same launcher): %d -> %d persistence alerts", n, n2)
	}
}
