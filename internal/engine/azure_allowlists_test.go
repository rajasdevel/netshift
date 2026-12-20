package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rajasdevel/netshift/internal/config"
	"github.com/rajasdevel/netshift/internal/eventlog"
	"github.com/rajasdevel/netshift/internal/store"
)

// docCluster is a fake DocumentDB cluster's firewall rules, as ARM documents.
// A write leaves a rule InProgress (or Dropping) for lag reads, like Azure's
// long-running operations. The list is eventually consistent, as in Azure:
// for listLag list reads after a PUT it omits a new rule and shows a
// replaced one as it was. paged makes the list report a next page.
type docCluster struct {
	rules   map[string]*docRule
	lag     int
	listLag int
	paged   bool
	fail    bool
	// failDelete makes a delete fail: the rule stays, Failed.
	failDelete bool
}

type docRule struct {
	doc      map[string]any
	pending  int
	deleting bool
	stale    int            // list reads that still show prev
	prev     map[string]any // the version before the last PUT, or nil
}

// listed is how the list shows r, or nil while the list omits it.
func (r *docRule) listed() map[string]any {
	if r.stale == 0 {
		return r.doc
	}
	r.stale--
	return r.prev
}

// advance moves every rule's pending operation one read closer to done.
func (c *docCluster) advance() {
	for name, r := range c.rules {
		if r.pending > 0 {
			r.pending--
			continue
		}
		if r.deleting && c.failDelete {
			r.deleting = false
			r.doc["properties"].(map[string]any)["provisioningState"] = "Failed"
		} else if r.deleting {
			delete(c.rules, name)
		} else if p := r.doc["properties"].(map[string]any); p["provisioningState"] == "InProgress" {
			p["provisioningState"] = "Succeeded"
			if c.fail {
				p["provisioningState"] = "Failed"
			}
		}
	}
}

// rest serves az rest requests for DocumentDB firewall rules.
func (f *deviceCloud) rest(args []string) ([]byte, error) {
	url, query, _ := strings.Cut(argValue(args, "--url"), "?")
	if query != "api-version=2025-09-01" {
		return nil, errors.New("unexpected api-version")
	}
	clusterID, rule, _ := strings.Cut(url, "/firewallRules")
	c := f.docdb[strings.ToLower(clusterID)]
	if c == nil {
		return nil, errors.New("(ResourceNotFound) cluster")
	}
	rule = strings.TrimPrefix(rule, "/")
	method := argValue(args, "--method")
	if rule == "" {
		if method != "get" {
			return nil, errors.New("unexpected collection method")
		}
		c.advance()
		page := map[string]any{"value": []any{}}
		for _, r := range c.rules {
			if doc := r.listed(); doc != nil {
				page["value"] = append(page["value"].([]any), doc)
			}
		}
		if c.paged {
			page["nextLink"] = "https://management.azure.com" + url + "?$skipToken=x"
		}
		return json.Marshal(page)
	}
	stored, found := foldKey(c.rules, rule)
	switch method {
	case "get":
		c.advance()
		if r := c.rules[stored]; r != nil {
			return json.Marshal(r.doc)
		}
		return nil, errors.New(`ERROR: Not Found({"error":{"code":"not_found","message":"The firewall rule ` + rule + ` cannot be found."}})`)
	case "put":
		key := "docdb:put:" + rule
		if err := f.rejected(key); err != nil {
			return nil, err
		}
		var body struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal([]byte(argValue(args, "--body")), &body); err != nil {
			return nil, err
		}
		body.Properties["provisioningState"] = "InProgress"
		r := &docRule{pending: c.lag, doc: map[string]any{"id": url, "name": rule, "type": "Microsoft.DocumentDB/mongoClusters/firewallRules", "systemData": map[string]any{"lastModifiedAt": "now"}, "properties": body.Properties}}
		r.stale = c.listLag
		if found {
			// PUT replaces the rule in place, keeping its stored name.
			old := c.rules[stored].doc
			r.doc["id"], r.doc["name"] = old["id"], stored
			r.prev = maps.Clone(old)
			r.prev["properties"] = maps.Clone(old["properties"].(map[string]any))
		}
		c.rules[stored] = r
		if err := f.wrote(key); err != nil {
			return nil, err
		}
		return json.Marshal(r.doc)
	case "delete":
		key := "docdb:delete:" + rule
		if err := f.rejected(key); err != nil {
			return nil, err
		}
		if found {
			c.rules[stored].pending, c.rules[stored].deleting = c.lag, true
			c.rules[stored].doc["properties"].(map[string]any)["provisioningState"] = "Dropping"
		}
		return nil, f.wrote(key)
	}
	return nil, errors.New("unexpected method " + method)
}

// ipListRes is a fake storage account's or key vault's network rules, with
// the Azure CLI's behavior: add skips an address that an entry already
// covers, remove drops every entry of the same network, and a key vault
// stores single addresses as /32.
type ipListRes struct {
	entries []string
	other   map[string]any // the rest of the network rule set
	id      string
	tags    map[string]string
	props   map[string]any // a key vault's other properties
}

func (f *deviceCloud) ipList(args []string) ([]byte, error) {
	kind, verb, name := args[0], args[2], argValue(args, "--name")
	switch {
	case kind == "keyvault" && args[1] == "show":
		verb = "show"
	case kind == "storage" && args[2] == "show":
		verb = "show"
	case kind == "storage":
		verb, name = args[3], argValue(args, "--account-name")
	}
	l := f.lists[strings.ToLower(kind+":"+name)]
	if l == nil {
		return nil, errors.New("(ResourceNotFound) " + name)
	}
	network := func(s string) netip.Prefix {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked()
		}
		return netip.PrefixFrom(netip.MustParseAddr(s), 32)
	}
	switch verb {
	case "show":
		if l.other == nil {
			return json.Marshal(map[string]any{"id": l.id, "name": name, "tags": l.tags, "network": nil})
		}
		doc := map[string]any{}
		for k, v := range l.other {
			doc[k] = v
		}
		rules := []map[string]string{}
		for _, e := range l.entries {
			if kind == "storage" {
				rules = append(rules, map[string]string{"ipAddressOrRange": e, "action": "Allow"})
			} else {
				rules = append(rules, map[string]string{"value": e})
			}
		}
		doc["ipRules"] = rules
		out := map[string]any{"id": l.id, "name": name, "tags": l.tags, "network": doc}
		if kind == "keyvault" {
			props := map[string]any{"networkAcls": doc, "provisioningState": "Succeeded"}
			for k, v := range l.props {
				props[k] = v
			}
			out["properties"] = props
		}
		return json.Marshal(out)
	case "add":
		key := kind + ":add:" + name
		if err := f.rejected(key); err != nil {
			return nil, err
		}
		for _, ip := range argValues(args, "--ip-address") {
			if p, err := netip.ParsePrefix(ip); kind == "storage" && err == nil && p.Bits() > 30 {
				return nil, errors.New("storage accounts do not accept /31 or /32 ranges: " + ip)
			}
			if slices.ContainsFunc(l.entries, func(e string) bool { return network(e).Overlaps(network(ip)) }) {
				continue
			}
			if kind == "keyvault" && !strings.Contains(ip, "/") {
				ip += "/32"
			}
			l.entries = append(l.entries, ip)
		}
		return []byte(`{}`), f.wrote(key)
	case "remove":
		key := kind + ":remove:" + name
		if err := f.rejected(key); err != nil {
			return nil, err
		}
		for _, ip := range argValues(args, "--ip-address") {
			l.entries = slices.DeleteFunc(l.entries, func(e string) bool { return network(e) == network(ip) })
		}
		return []byte(`{}`), f.wrote(key)
	}
	return nil, errors.New("unexpected list verb " + verb)
}

// allowlistFixture is deviceFixture plus a DocumentDB cluster with someone
// else's rule, a storage account, and a key vault. Both lists start with an
// unrelated address, a range, and 8.8.8.8 from sam@laptop's legacy history.
func allowlistFixture(t *testing.T) (*Engine, *deviceCloud) {
	t.Helper()
	e, f := deviceFixture(t)
	a := e.Config.Actions["allow"]
	base := config.Target{Subscription: "00000000-0000-0000-0000-000000000001", ResourceGroup: "test-group"}
	doc, storage, vault := base, base, base
	doc.ID, doc.Kind, doc.Server = "cluster", config.KindDocumentDB, "cluster-one"
	storage.ID, storage.Kind, storage.Resource = "files", config.KindStorage, "filesaccount"
	vault.ID, vault.Kind, vault.Resource = "secrets", config.KindKeyVault, "secrets-vault"
	a.Targets = append(a.Targets, doc, storage, vault)
	e.Config.Actions["allow"] = a
	if err := e.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	other := doc
	other.Rule = "someone-else"
	f.docdb = map[string]*docCluster{strings.ToLower(strings.TrimSuffix(expectedResourceID(doc), "/firewallRules/")): {rules: map[string]*docRule{
		other.Rule: {doc: map[string]any{"id": expectedResourceID(other), "name": other.Rule, "properties": map[string]any{"provisioningState": "Succeeded", "startIpAddress": "4.4.4.4", "endIpAddress": "4.4.4.4"}}},
	}}}
	f.lists = map[string]*ipListRes{
		"storage:filesaccount":   {id: expectedResourceID(storage), tags: map[string]string{"owner": "data team"}, entries: []string{"9.9.9.9", "4.2.2.0/24", "8.8.8.8"}, other: map[string]any{"defaultAction": "Deny", "bypass": "AzureServices", "virtualNetworkRules": []any{}, "resourceAccessRules": []any{}}},
		"keyvault:secrets-vault": {id: expectedResourceID(vault), props: map[string]any{"accessPolicies": []any{"reader"}}, entries: []string{"9.9.9.9/32", "4.2.2.0/24", "8.8.8.8/32"}, other: map[string]any{"defaultAction": "Deny", "bypass": "AzureServices", "virtualNetworkRules": []any{}}},
	}
	return deviceEngine(t, e.Config, f, e.Config.Identity), f
}

// cluster returns the fixture's DocumentDB cluster.
func (f *deviceCloud) cluster() *docCluster {
	for _, c := range f.docdb {
		return c
	}
	return nil
}

// docIPs returns each DocumentDB rule's address, by rule name.
func (f *deviceCloud) docIPs(t *testing.T) map[string]string {
	t.Helper()
	got := map[string]string{}
	for name, r := range f.cluster().rules {
		p := r.doc["properties"].(map[string]any)
		if p["startIpAddress"] != p["endIpAddress"] {
			t.Fatalf("%s is a range", name)
		}
		got[name] = p["startIpAddress"].(string)
	}
	return got
}

func assertList(t *testing.T, f *deviceCloud, key string, want ...string) {
	t.Helper()
	if got := f.lists[key].entries; !sameStrings(got, want) {
		t.Fatalf("%s = %v, want %v", key, got, want)
	}
}

func TestDocumentDBRulesFollowEachIdentity(t *testing.T) {
	e, f := allowlistFixture(t)
	a := e.Config.Actions["allow"]
	doc := a.Targets[3]
	laptop := deviceRuleTarget(e.Config, doc, "sam@laptop").Rule
	desktop := deviceRuleTarget(e.Config, doc, "sam@desktop").Rule
	if len(laptop) > 80 {
		t.Fatal("rule name too long for DocumentDB:", laptop)
	}
	driveDevice(t, e, "8.8.4.4")
	home := deviceEngine(t, e.Config, f, "sam@desktop")
	driveDevice(t, home, "1.1.1.1")
	driveDevice(t, e, "208.67.222.222")
	want := map[string]string{"someone-else": "4.4.4.4", laptop: "208.67.222.222", desktop: "1.1.1.1"}
	if got := f.docIPs(t); !mapsEqual(got, want) {
		t.Fatal(got)
	}
	if f.writes["docdb:put:"+laptop] != 2 || f.writes["docdb:put:"+desktop] != 1 {
		t.Fatal("rules were not created once and then updated in place:", f.writes)
	}
	writes := maps.Clone(f.writes)
	driveDevice(t, e, "208.67.222.222")
	if !maps.Equal(f.writes, writes) {
		t.Fatal("an unchanged address rewrote a rule")
	}
	if err := e.retireDevice(context.Background(), "allow", a, "sam@desktop"); err != nil {
		t.Fatal(err)
	}
	delete(want, desktop)
	if got := f.docIPs(t); !mapsEqual(got, want) {
		t.Fatal("retirement left", got)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestDocumentDBWaitsForAzureToFinish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := allowlistFixture(t)
		f.cluster().lag = 3
		driveDevice(t, e, "8.8.4.4")
		own := deviceRuleTarget(e.Config, e.Config.Actions["allow"].Targets[3], e.Config.Identity).Rule
		if f.cluster().rules[own].doc["properties"].(map[string]any)["provisioningState"] != "Succeeded" {
			t.Fatal("finished before Azure did")
		}
		if err := e.retireDevice(context.Background(), "allow", e.Config.Actions["allow"], "sam@laptop"); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.cluster().rules[own]; ok {
			t.Fatal("retirement finished while the rule was still dropping")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e, f := allowlistFixture(t)
		f.cluster().lag, f.cluster().fail = 1, true
		e.State.IP = "8.8.4.4"
		err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
		if err == nil || !strings.Contains(err.Error(), "Azure reports Failed") {
			t.Fatal(err)
		}
	})
}

// Azure's rule list can omit a rule for a few seconds after it is created and
// show the earlier version after an update; neither may end the wait.
func TestDocumentDBWaitsForTheListToCatchUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := allowlistFixture(t)
		f.cluster().listLag = 3
		driveDevice(t, e, "8.8.4.4")
		own := deviceRuleTarget(e.Config, e.Config.Actions["allow"].Targets[3], e.Config.Identity)
		if got := f.docIPs(t)[own.Rule]; got != "8.8.4.4" {
			t.Fatal(got)
		}
		if err := e.putDocumentDBRule(context.Background(), e.Config.Actions["allow"], own, "8.8.8.8"); err != nil {
			t.Fatal(err)
		}
		if r := f.cluster().rules[own.Rule]; r.stale != 0 {
			t.Fatalf("stopped waiting while the list still showed %v", r.prev["properties"])
		}
		driveDevice(t, e, "9.9.9.9")
		if got := f.docIPs(t)[own.Rule]; got != "9.9.9.9" {
			t.Fatal(got)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e, f := allowlistFixture(t)
		f.cluster().listLag = 1 << 30
		own := deviceRuleTarget(e.Config, e.Config.Actions["allow"].Targets[3], e.Config.Identity)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		err := e.putDocumentDBRule(ctx, e.Config.Actions["allow"], own, "8.8.4.4")
		if err == nil || !strings.Contains(err.Error(), "still not listed") || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}

// A lagging list must not hide a device's rule from its retirement, end a
// delete early, or make a failed delete wait out the timeout.
func TestDocumentDBDeletesSeeThroughTheList(t *testing.T) {
	setup := func(t *testing.T) (*Engine, *deviceCloud, config.Target) {
		e, f := allowlistFixture(t)
		driveDevice(t, e, "8.8.4.4")
		return e, f, deviceRuleTarget(e.Config, e.Config.Actions["allow"].Targets[3], e.Config.Identity)
	}
	synctest.Test(t, func(t *testing.T) {
		e, f, own := setup(t)
		r := f.cluster().rules[own.Rule]
		r.stale, r.prev = 1<<30, nil // created moments ago: not listed yet
		err := e.retireDevice(context.Background(), "allow", e.Config.Actions["allow"], "sam@laptop")
		if err == nil || !strings.Contains(err.Error(), "not listed yet") {
			t.Fatal("retired while the rule was unlisted:", err)
		}
		r.stale = 0
		if err := e.retireDevice(context.Background(), "allow", e.Config.Actions["allow"], "sam@laptop"); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.cluster().rules[own.Rule]; ok {
			t.Fatal("rule kept")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e, f, own := setup(t)
		f.cluster().lag = 2
		// An earlier failed write still shows in the list; the delete waits
		// for the rule itself to go.
		r := f.cluster().rules[own.Rule]
		r.prev = maps.Clone(r.doc)
		r.prev["properties"] = map[string]any{"provisioningState": "Failed", "startIpAddress": "8.8.4.4", "endIpAddress": "8.8.4.4"}
		f.cluster().listLag = 0
		if _, err := e.documentDB(context.Background(), e.Config.Actions["allow"], "delete", expectedResourceID(own), ""); err != nil {
			t.Fatal(err)
		}
		r.stale = 2
		if err := e.awaitDocumentDB(context.Background(), e.Config.Actions["allow"], own, ""); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.cluster().rules[own.Rule]; ok {
			t.Fatal("delete ended before Azure finished it")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e, f, own := setup(t)
		f.cluster().lag, f.cluster().failDelete = 1, true
		start := time.Now()
		err := e.deleteDocumentDBRule(context.Background(), e.Config.Actions["allow"], own)
		if err == nil || !strings.Contains(err.Error(), "Azure reports Failed") || time.Since(start) > time.Minute {
			t.Fatal(err, time.Since(start))
		}
	})
}

func TestDocumentDBRefusesAPagedRuleList(t *testing.T) {
	e, f := allowlistFixture(t)
	f.cluster().paged = true
	e.State.IP = "8.8.4.4"
	err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
	if err == nil || !strings.Contains(err.Error(), "more than one page") {
		t.Fatal(err)
	}
	for key := range f.writes {
		if strings.HasPrefix(key, "docdb:") || strings.HasPrefix(key, "nsg:") {
			t.Fatal("wrote before proving the rule absent:", key)
		}
	}
}

func TestIPListsKeepUnrelatedEntriesAndFollowEveryIdentity(t *testing.T) {
	e, f := allowlistFixture(t)
	a := e.Config.Actions["allow"]
	driveDevice(t, e, "8.8.4.4")
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "8.8.4.4")
	assertList(t, f, "keyvault:secrets-vault", "9.9.9.9/32", "4.2.2.0/24", "8.8.4.4/32")
	home := deviceEngine(t, e.Config, f, "sam@desktop")
	driveDevice(t, home, "1.1.1.1")
	// An address inside a listed range is already allowed; the CLI would not add it.
	other := deviceEngine(t, e.Config, f, "lee@laptop")
	driveDevice(t, other, "4.2.2.2")
	driveDevice(t, e, "208.67.222.222")
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "1.1.1.1", "208.67.222.222")
	assertList(t, f, "keyvault:secrets-vault", "9.9.9.9/32", "4.2.2.0/24", "1.1.1.1/32", "208.67.222.222/32")
	for _, key := range []string{"storage:filesaccount", "keyvault:secrets-vault"} {
		if len(f.lists[key].other) == 0 || f.lists["keyvault:secrets-vault"].other["defaultAction"] != "Deny" {
			t.Fatal("other network settings changed")
		}
	}
	if s := other.State.Action("allow").Targets["files"]; s == nil || s.AppliedIP != "4.2.2.2" {
		t.Fatal("an address inside a listed range got no receipt")
	}
	writes := maps.Clone(f.writes)
	driveDevice(t, e, "208.67.222.222")
	if !maps.Equal(f.writes, writes) {
		t.Fatal("an unchanged list was rewritten")
	}
	if err := e.retireDevice(context.Background(), "allow", a, "sam@desktop"); err != nil {
		t.Fatal(err)
	}
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "208.67.222.222")
	assertList(t, f, "keyvault:secrets-vault", "9.9.9.9/32", "4.2.2.0/24", "208.67.222.222/32")
}

func TestIPListAndDocumentDBDryRunWriteNothing(t *testing.T) {
	e, f := allowlistFixture(t)
	e.Apply = false
	e.State.IP = "8.8.4.4"
	if err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false); err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 0 {
		t.Fatal("dry run wrote", f.writes)
	}
}

func TestIPListRefusesAChangeMadeDuringPlanning(t *testing.T) {
	e, f := allowlistFixture(t)
	reads := 0
	l := f.lists["storage:filesaccount"]
	e.Runner = serial(func(ctx context.Context, program string, args, env []string) ([]byte, error) {
		if args[0] == "storage" && args[2] == "show" {
			if reads++; reads == 3 {
				// Someone adds an address between the planning read and the write.
				l.entries = append(l.entries, "1.0.0.1")
			}
		}
		return f.Run(ctx, program, args, env)
	})
	e.State.IP = "8.8.4.4"
	err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
	if err == nil || !strings.Contains(err.Error(), "changed during planning") {
		t.Fatal(err)
	}
	if f.writes["storage:add:filesaccount"] != 0 {
		t.Fatal("wrote from a stale plan")
	}
}

func TestPlanIPList(t *testing.T) {
	for _, c := range []struct {
		before, active, known, remove, add []string
	}{
		{[]string{"1.1.1.1", "8.8.4.4/32", "9.9.9.0/24"}, []string{"8.8.4.4"}, []string{"1.1.1.1", "8.8.4.4"}, []string{"1.1.1.1"}, nil},
		{[]string{"9.9.9.0/24"}, []string{"9.9.9.9", "4.4.4.4", "4.4.4.4"}, nil, nil, []string{"4.4.4.4"}},
		{[]string{"1.0.0.1"}, nil, nil, nil, nil},
		{[]string{"1.0.0.1", "4.2.2.2"}, nil, []string{"1.0.0.1", "4.2.2.2"}, []string{"1.0.0.1", "4.2.2.2"}, nil},
	} {
		remove, add := planIPList(c.before, c.active, c.known)
		if !slices.Equal(remove, c.remove) || !slices.Equal(add, c.add) {
			t.Fatal(c, remove, add)
		}
	}
}

func TestDeviceOnlyTargetsValidate(t *testing.T) {
	e, _ := allowlistFixture(t)
	for _, c := range []struct {
		name, want string
		edit       func(*config.Config, *config.ActionConfig)
	}{
		{"no devices", "allow/cluster: documentdb targets need devices", func(_ *config.Config, a *config.ActionConfig) {
			a.Devices = nil
			a.Targets = a.Targets[3:4]
		}},
		{"rule", "allow/files: a storage target needs only subscription, resource_group, and resource", func(_ *config.Config, a *config.ActionConfig) { a.Targets[4].Rule = "mine" }},
		{"server on a list", "allow/secrets: a keyvault target needs only subscription, resource_group, and resource", func(_ *config.Config, a *config.ActionConfig) { a.Targets[5].Server = "x" }},
		{"cluster name in a URL", "allow/cluster: a documentdb target needs only subscription, resource_group, and server", func(_ *config.Config, a *config.ActionConfig) { a.Targets[3].Server = "one/../two" }},
		{"group in a URL", "allow/cluster: a documentdb target needs only subscription, resource_group, and server", func(_ *config.Config, a *config.ActionConfig) { a.Targets[3].ResourceGroup = "g?x=1" }},
		{"duplicate list", "allow: files2: only one target per storage resource is allowed in a device action", func(_ *config.Config, a *config.ActionConfig) {
			dup := a.Targets[4]
			dup.ID = "files2"
			dup.Resource = "FilesAccount"
			a.Targets = append(a.Targets, dup)
		}},
		{"long profile", "allow: cluster: DocumentDB rule names include the profile name; use a profile name of at most 17 characters", func(c *config.Config, a *config.ActionConfig) {
			c.Profile = "eighteen-chars-xyz"
			a.Devices.TagPrefix = "netshift." + c.Profile + ".device."
			a.Devices.LegacyTag = ""
			a.Devices.LegacyIdentity = ""
		}},
	} {
		raw, _ := json.Marshal(e.Config)
		var cfg config.Config
		json.Unmarshal(raw, &cfg)
		a := cfg.Actions["allow"]
		c.edit(&cfg, &a)
		cfg.Actions = map[string]config.ActionConfig{"allow": a}
		if err := cfg.Validate(); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	longest := e.Config
	longest.Profile = "seventeen-chars-x"
	a := longest.Actions["allow"]
	a.Devices = &config.DevicesConfig{TagPrefix: "netshift." + longest.Profile + ".device.", HistoryLimit: 10}
	longest.Actions = map[string]config.ActionConfig{"allow": a}
	if err := longest.Validate(); err != nil {
		t.Fatal(err)
	}
	long := deviceRuleTarget(longest, a.Targets[3], strings.Repeat("u", 40)+"@"+strings.Repeat("h", 60)).Rule
	if len(long) != 80 {
		t.Fatal("longest DocumentDB rule name is", len(long), "characters")
	}
	shared := e.Config
	other := shared.Actions["allow"]
	other.Devices = &config.DevicesConfig{TagPrefix: "netshift.test.other.", HistoryLimit: 10}
	shared.Actions = map[string]config.ActionConfig{"allow": shared.Actions["allow"], "again": other}
	if err := config.ValidateDeviceActions(shared); err == nil || !strings.Contains(err.Error(), "share a PostgreSQL server, DocumentDB cluster, storage account, or key vault") {
		t.Fatal(err)
	}
}

func TestIPListRefusesSurprisesAndLimits(t *testing.T) {
	for _, c := range []struct {
		name, want string
		edit       func(*deviceCloud)
	}{
		{"no network rules", "no network rules to keep", func(f *deviceCloud) { f.lists["keyvault:secrets-vault"].other = nil }},
		{"another resource", "identity does not match", func(f *deviceCloud) { f.lists["storage:filesaccount"].id += "-elsewhere" }},
		{"full list", "would exceed Azure's limit of 400 entries", func(f *deviceCloud) {
			l := f.lists["storage:filesaccount"]
			for i := range 397 {
				l.entries = append(l.entries, fmt.Sprintf("11.0.%d.%d", i/250, i%250+1))
			}
		}},
	} {
		e, f := allowlistFixture(t)
		c.edit(f)
		e.State.IP = "8.8.4.4"
		err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		for key := range f.writes {
			// A refused list read stops the action before any target. A full
			// list fails only its own target: the vault still reaches the address.
			if strings.HasPrefix(key, "storage:") || strings.HasPrefix(key, "keyvault:") && c.name != "full list" {
				t.Errorf("%s: wrote %s", c.name, key)
			}
		}
		if c.name == "full list" {
			assertList(t, f, "keyvault:secrets-vault", "9.9.9.9/32", "4.2.2.0/24", "8.8.4.4/32")
		}
	}
}

func TestLateStaleListWriteIsCaught(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	stale, writes := false, f.writes["storage:add:filesaccount"]
	e.Runner = serial(func(ctx context.Context, program string, args, env []string) ([]byte, error) {
		// A watcher with an old registry puts the previous address back just
		// after this pass verified the list, before the registry reload.
		if !stale && f.writes["storage:add:filesaccount"] > writes && args[0] == "network" && args[2] == "show" {
			stale = true
			l := f.lists["storage:filesaccount"]
			l.entries = append(l.entries, "8.8.4.4")
		}
		return f.Run(ctx, program, args, env)
	})
	driveDevice(t, e, "208.67.222.222")
	if !stale {
		t.Fatal("the stale write did not happen")
	}
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "208.67.222.222")
}

// TestLegacyProfileAddsAPostgresServerWithoutRule checks that a server added
// after a legacy migration gets its per-identity rule and nothing else.
func TestLegacyProfileAddsAPostgresServerWithoutRule(t *testing.T) {
	e, f := deviceFixture(t)
	a := e.Config.Actions["allow"]
	if a.Devices.LegacyIdentity != e.Config.Identity {
		t.Fatal("fixture is not a legacy profile")
	}
	added := fixtureTarget("added", "postgres")
	added.Rule, added.BootstrapIP = "", ""
	a.Targets = append(a.Targets, added)
	e.Config.Actions["allow"] = a
	if err := e.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	f.pg["added"] = map[string]azureRule{}
	driveDevice(t, e, "8.8.4.4")
	own := deviceRuleTarget(e.Config, added, e.Config.Identity).Rule
	if r := f.pg["added"][own]; r.StartIP != "8.8.4.4" || len(f.pg["added"]) != 1 {
		t.Fatal(f.pg["added"])
	}
	if err := e.retireDevice(context.Background(), "allow", a, e.Config.Identity); err != nil {
		t.Fatal(err)
	}
	if len(f.pg["added"]) != 0 {
		t.Fatal("retirement left", f.pg["added"])
	}
}

func TestKeyVaultWriteThatChangesOtherPropertiesFails(t *testing.T) {
	e, f := allowlistFixture(t)
	f.afterWrite = func(key string) {
		if key == "keyvault:add:secrets-vault" {
			// The CLI writes the whole vault back: a policy changed meanwhile is lost.
			f.lists["keyvault:secrets-vault"].props["accessPolicies"] = []any{}
		}
	}
	e.State.IP = "8.8.4.4"
	err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
	if err == nil || !strings.Contains(err.Error(), "changed other entries or settings") {
		t.Fatal(err)
	}
}

func TestPendingListWriteThatLostAnEntryStops(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	target := e.Config.Actions["allow"].Targets[4]
	s := e.sharedState("allow", expectedResourceID(target)+"#")
	s.Pending = &store.HistoryRecord{Status: statusDeviceIntent, Target: target.ID, ResourceID: expectedResourceID(target), IP: "208.67.222.222", AfterSources: []string{"9.9.9.9", "4.2.2.0/24", "208.67.222.222"}}
	l := f.lists["storage:filesaccount"]
	l.entries = slices.DeleteFunc(l.entries, func(e string) bool { return e == "9.9.9.9" })
	e.State.IP = "208.67.222.222"
	err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false)
	if err == nil || !strings.Contains(err.Error(), "lost an unrelated entry") {
		t.Fatal(err)
	}
	if s.Pending == nil {
		t.Fatal("the evidence was superseded")
	}
}

func TestRetirementRechecksListsBeforeDroppingTheRecord(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	home := deviceEngine(t, e.Config, f, "sam@desktop")
	driveDevice(t, home, "1.1.1.1")
	a := e.Config.Actions["allow"]
	f.afterWrite = func(key string) {
		if key == "keyvault:remove:secrets-vault" {
			// The desktop's old watcher puts its address back after cleanup verified it.
			l := f.lists["storage:filesaccount"]
			l.entries = append(l.entries, "1.1.1.1")
			f.afterWrite = nil
		}
	}
	err := e.retireDevice(context.Background(), "allow", a, "sam@desktop")
	if err == nil || !strings.Contains(err.Error(), "changed during retirement") {
		t.Fatal(err)
	}
	for _, n := range f.nsgs {
		if _, ok := n.Tags[deviceTag(a, "sam@desktop", false)]; !ok {
			t.Fatal("active record dropped while a list still allows the retired address")
		}
	}
	if err = e.retireDevice(context.Background(), "allow", a, "sam@desktop"); err != nil {
		t.Fatal(err)
	}
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "8.8.4.4")
}

func TestRetirementPreviewReportsAListAddressItCannotRemove(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	home := deviceEngine(t, e.Config, f, "sam@desktop")
	driveDevice(t, home, "1.1.1.1")
	a := e.Config.Actions["allow"]
	// An unreadable record mentions the desktop's address; another address of
	// the desktop is still removable.
	for _, n := range f.nsgs {
		n.Tags[deviceTag(a, "lee@laptop", false)] = `{"v":3,"id":"lee@laptop","ips":["1.1.1.1"],"r":1}`
	}
	l := f.lists["storage:filesaccount"]
	l.entries = append(l.entries, "208.67.222.222")
	reg, err := e.readRetiring(context.Background(), a, "sam@desktop")
	if err != nil {
		t.Fatal(err)
	}
	reg.Histories["sam@desktop"] = append(reg.Histories["sam@desktop"], "208.67.222.222")
	d := reg.Devices["sam@desktop"]
	d.Retired = true
	reg.Devices["sam@desktop"] = d
	e.Apply = false
	p := devicePass{mode: modeRetire, retired: "sam@desktop"}
	err = e.reconcileDeviceList(context.Background(), "allow", a, a.Targets[4], reg, p)
	if err == nil || !strings.Contains(err.Error(), "[1.1.1.1] stays allowed") {
		t.Fatal("preview hid a retained address:", err)
	}
}

func TestInitRefusesFileReferences(t *testing.T) {
	for _, v := range []string{"group/@file", "group/name=@token.txt", "@group/name"} {
		if _, err := splitResource(v, 2); err == nil {
			t.Error("accepted", v)
		}
	}
}

// TestInterruptedListAndDocumentDBWritesRecover checks that a write that
// lands but is not verified, because the CLI timed out, is completed and its
// intent settled by the next run.
func TestInterruptedListAndDocumentDBWritesRecover(t *testing.T) {
	for _, key := range []string{"storage:add:filesaccount", "keyvault:remove:secrets-vault", "docdb:put:"} {
		e, f := allowlistFixture(t)
		own := deviceRuleTarget(e.Config, e.Config.Actions["allow"].Targets[3], e.Config.Identity).Rule
		if key == "docdb:put:" {
			key += own
		}
		f.failAfter = key
		e.State.IP = "8.8.4.4"
		if err := e.runDevices(context.Background(), "allow", e.Config.Actions["allow"], e.State.IP, false); err == nil {
			t.Fatal(key, "interrupted write reported success")
		}
		driveDevice(t, e, "8.8.4.4")
		assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "8.8.4.4")
		assertList(t, f, "keyvault:secrets-vault", "9.9.9.9/32", "4.2.2.0/24", "8.8.4.4/32")
		if f.docIPs(t)[own] != "8.8.4.4" {
			t.Fatal(key, f.docIPs(t))
		}
		for _, target := range e.Config.Actions["allow"].Targets[3:] {
			id := expectedResourceID(target)
			if target.Kind == config.KindDocumentDB {
				id = expectedResourceID(deviceRuleTarget(e.Config, target, e.Config.Identity))
			}
			if e.pendingWrite("allow", id+"#") != nil {
				t.Fatal(key, "left a pending intent on", target.ID)
			}
		}
	}
}

func TestListRetirementLogsTheRetiredAddresses(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	home := deviceEngine(t, e.Config, f, "sam@desktop")
	driveDevice(t, home, "1.1.1.1")
	var log bytes.Buffer
	e.Log = eventlog.Logger{Out: &log}
	if err := e.retireDevice(context.Background(), "allow", e.Config.Actions["allow"], "sam@desktop"); err != nil {
		t.Fatal(err)
	}
	retired := 0
	for _, event := range logEvents(t, &log) {
		switch event["event"] {
		case "unplaced_address_removed":
			t.Fatalf("retirement logged an unplaced removal: %v", event)
		case "retired_address_removed":
			if event["target"] == "files" || event["target"] == "secrets" {
				retired++
			}
		}
	}
	if retired != 2 {
		t.Fatal("list retirements logged:", retired)
	}
}

func TestDocumentDBRejectsInvalidAddressBeforeCLI(t *testing.T) {
	e, f := allowlistFixture(t)
	f.gate = func(context.Context, []string) error { t.Fatal("unexpected CLI call"); return nil }
	a := e.Config.Actions["allow"]
	if err := e.putDocumentDBRule(t.Context(), a, targetByID(a, "cluster"), `8.8.4.4"`); err == nil {
		t.Fatal("accepted malformed address")
	}
}

// A failed intent save cannot reserve an unrelated range that someone else
// later removes. A restart must plan from the new list without restoring it.
func TestUnsentListIntentDoesNotBlockRetry(t *testing.T) {
	e, f := allowlistFixture(t)
	driveDevice(t, e, "8.8.4.4")
	a := e.Config.Actions["allow"]
	key := expectedResourceID(targetByID(a, "files")) + "#"
	failed := errors.New("disk full")
	e.Save = func(s *store.State) error {
		if e.pendingWrite("allow", key) != nil {
			return failed
		}
		return store.Save(e.StatePath, s)
	}
	e.State.IP = "208.67.222.222"
	before := f.writes["storage:add:filesaccount"]
	if err := e.runDevices(t.Context(), "allow", a, e.State.IP, false); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if f.writes["storage:add:filesaccount"] != before {
		t.Fatal("sent an uncommitted write")
	}
	e.Save = nil
	if err := e.save(); err != nil {
		t.Fatal(err)
	}
	l := f.lists["storage:filesaccount"]
	l.entries = slices.DeleteFunc(l.entries, func(s string) bool { return s == "4.2.2.0/24" })
	state, err := store.Load(e.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted := &Engine{Config: e.Config, State: state, StatePath: e.StatePath, Apply: true, Runner: f}
	driveDevice(t, restarted, "208.67.222.222")
	assertList(t, f, "storage:filesaccount", "9.9.9.9", "208.67.222.222")
}
