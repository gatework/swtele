package command

import "testing"

func TestForegroundCollection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		args    []string
		service bool
		want    bool
	}{
		{"direct", []string{"collect", "--native-only", "--all", "--parallel", "50"}, false, true},
		{"alias", []string{"--environment", "test", "采集", "--all"}, false, true},
		{"managed", []string{"collect", "--all"}, true, false},
		{"watch", []string{"watch"}, false, false},
		{"live read", []string{"devices", "--live"}, false, false},
		{"query collection", []string{"health", "--collect"}, false, false},
		{"flag text", []string{"--environment", "collect", "devices"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := map[string]string{}
			if tc.service {
				env["GATEWORK_SERVICE_LIMITS"] = "1"
			}
			if got := foregroundCollection(tc.args, env); got != tc.want {
				t.Fatalf("foreground collection = %v, want %v", got, tc.want)
			}
		})
	}
}
