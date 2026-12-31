package events

import "testing"

func TestRingOverwriteAndQuery(t *testing.T) {
	r := NewRing(3)
	for i := 0; i < 5; i++ {
		typ := TypeAuth
		if i%2 == 1 {
			typ = TypeDetach
		}
		r.Add(Event{Type: typ, IMSI: string(rune('a' + i))})
	}
	if r.Len() != 3 {
		t.Fatalf("len = %d", r.Len())
	}
	all := r.Query(0, "", 0)
	if len(all) != 3 || all[0].ID != 5 || all[2].ID != 3 {
		t.Fatalf("unexpected order: %+v", all)
	}
	if got := r.Query(4, "", 0); len(got) != 1 || got[0].ID != 5 {
		t.Fatalf("since filter: %+v", got)
	}
	if got := r.Query(0, TypeDetach, 0); len(got) != 1 || got[0].ID != 4 {
		t.Fatalf("type filter: %+v", got)
	}
	if got := r.Query(0, "", 2); len(got) != 2 {
		t.Fatalf("limit: %+v", got)
	}
	if all[0].Time.IsZero() {
		t.Fatal("time not stamped")
	}
}
