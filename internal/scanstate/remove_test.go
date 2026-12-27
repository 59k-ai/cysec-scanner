// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanstate

import (
	"reflect"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
)

// TestRemoveLeavesNoRow walks every list of the payload whose rows name an asset,
// so it also fails for a list that is added later and forgotten in remove.
func TestRemoveLeavesNoRow(t *testing.T) {
	st := New("full", "test")
	st.AddAsset(payload.AssetItem{ExternalID: "gone"})
	st.AddAsset(payload.AssetItem{ExternalID: "kept"})
	for _, id := range []string{"gone", "kept"} {
		_, _ = st.UpdateAssetBanners(id, func(_ *payload.AssetItem, b map[int]string) error {
			b[22] = "SSH-2.0"
			return nil
		})
		st.SetPortTarget(id, "", "no_address")
		st.SetPortScanned(id)
	}
	pl := reflect.ValueOf(&st.pl).Elem()
	lists := map[string]reflect.Value{}
	for i := range pl.NumField() {
		list := pl.Field(i)
		if list.Kind() != reflect.Slice || list.Type().Elem().Kind() != reflect.Struct {
			continue
		}
		if _, names := list.Type().Elem().FieldByName("AssetExternalID"); !names {
			continue
		}
		for _, id := range []string{"gone", "kept"} {
			row := reflect.New(list.Type().Elem()).Elem()
			row.FieldByName("AssetExternalID").SetString(id)
			list.Set(reflect.Append(list, row))
		}
		lists[pl.Type().Field(i).Name] = list
	}
	if len(lists) < 6 {
		t.Fatalf("only %d lists name an asset", len(lists))
	}
	before := st.Payload()

	st.RemoveAssets([]string{"gone"})
	st.AddSoftwareInventory(payload.SoftwareInventoryItem{AssetExternalID: "gone"})
	st.AddMissingKb(payload.MissingKbItem{AssetExternalID: "gone"})
	st.AddConfigurationCheck(payload.ConfigurationCheckItem{AssetExternalID: "gone"})
	st.AddAsset(payload.AssetItem{ExternalID: "gone"})
	for name, list := range lists {
		if list.Len() != 1 || list.Index(0).FieldByName("AssetExternalID").String() != "kept" {
			t.Errorf("%s = %v", name, list)
		}
	}
	if as := st.Assets(); len(as) != 1 || as[0].ExternalID != "kept" {
		t.Errorf("assets = %v", as)
	}
	if _, skip := st.PortTarget("gone"); len(st.ServiceBanners("gone")) != 0 || skip != "" || st.PortScanned("gone") {
		t.Error("state of the removed asset is left")
	}
	if len(st.ServiceBanners("kept")) != 1 || !st.PortScanned("kept") {
		t.Error("state of the other asset is lost")
	}
	if len(before.Assets) != 2 || before.MissingKbs[0].AssetExternalID != "gone" {
		t.Error("an earlier snapshot changed")
	}
}

func TestUpdateAssetsExcludes(t *testing.T) {
	st := New("full", "test")
	st.SetExclude(func(a payload.AssetItem) bool { return a.Hostname == "secret" })
	var events []string
	st.AddAsset(payload.AssetItem{ExternalID: "a"})
	st.AddAsset(payload.AssetItem{ExternalID: "b"})
	st.SetObserver(&Observer{OnAsset: func(a payload.AssetItem) { events = append(events, a.ExternalID) }})
	st.UpdateAssets(func(a *payload.AssetItem) bool {
		a.Hostname = map[string]string{"a": "secret", "b": "open"}[a.ExternalID]
		return true
	})
	if as := st.Assets(); len(as) != 1 || as[0].ExternalID != "b" || !reflect.DeepEqual(events, []string{"b"}) {
		t.Errorf("assets %v, events %v", as, events)
	}
}

// TestRefusedAddKeepsTheRecordedAsset: rows of an asset stay possible if only a
// second record with its id was refused.
func TestRefusedAddKeepsTheRecordedAsset(t *testing.T) {
	st := New("full", "test")
	st.SetExclude(func(a payload.AssetItem) bool { return a.Hostname == "secret" })
	st.AddAsset(payload.AssetItem{ExternalID: "a"})
	for _, id := range []string{"a", "b"} {
		st.AddAsset(payload.AssetItem{ExternalID: id, Hostname: "secret"})
		st.AddMissingKb(payload.MissingKbItem{AssetExternalID: id})
	}
	if rows := st.Payload().MissingKbs; len(rows) != 1 || rows[0].AssetExternalID != "a" {
		t.Errorf("rows = %v", rows)
	}
}

// TestRefusedIDIsClearedByAValidAdd: only a removed id stays blocked.
func TestRefusedIDIsClearedByAValidAdd(t *testing.T) {
	for name, add := range map[string]func(*ScanState, payload.AssetItem){
		"AddAsset":      (*ScanState).AddAsset,
		"AddAssetIfNew": func(st *ScanState, a payload.AssetItem) { st.AddAssetIfNew(a) },
	} {
		st := New("full", "test")
		st.SetExclude(func(a payload.AssetItem) bool { return a.Hostname == "secret" })
		row := func(kb string) { st.AddMissingKb(payload.MissingKbItem{AssetExternalID: "a", KBID: kb}) }
		add(st, payload.AssetItem{ExternalID: "a", Hostname: "secret"})
		row("between")
		add(st, payload.AssetItem{ExternalID: "a"})
		row("after")
		if pl := st.Payload(); len(pl.Assets) != 1 || len(pl.MissingKbs) != 1 || pl.MissingKbs[0].KBID != "after" {
			t.Errorf("%s: assets %v, rows %v", name, pl.Assets, pl.MissingKbs)
		}
		st.UpdateAsset("a", func(a *payload.AssetItem) { a.Hostname = "secret" })
		add(st, payload.AssetItem{ExternalID: "a"})
		row("removed")
		if pl := st.Payload(); len(pl.Assets) != 0 || len(pl.MissingKbs) != 0 {
			t.Errorf("%s after removal: assets %v, rows %v", name, pl.Assets, pl.MissingKbs)
		}
	}
}
