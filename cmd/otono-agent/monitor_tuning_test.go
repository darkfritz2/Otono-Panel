package main

import "testing"

func TestTuningRules(t *testing.T) {
	has := func(list []tuningAdvice, setting string) bool {
		for _, a := range list {
			if a.Setting == setting {
				return true
			}
		}
		return false
	}
	vars := map[string]string{"innodb_buffer_pool_size": "134217728", "max_connections": "151", "key_buffer_size": "134217728",
		"tmp_table_size": "16777216", "max_heap_table_size": "16777216", "slow_query_log": "ON", "innodb_file_per_table": "ON", "query_cache_type": "OFF"}
	ram := int64(2 << 30)

	// Fresh restart: 1 GB of InnoDB data in a 128 MB pool is advised; counter ratios are not.
	young := map[string]int64{"Uptime": 600, "Created_tmp_tables": 5000, "Created_tmp_disk_tables": 4000, "Max_used_connections": 5}
	got := tuningRules(young, vars, map[string]int64{"InnoDB": 1 << 30}, ram)
	if !has(got, "innodb_buffer_pool_size") || !has(got, "key_buffer_size") || has(got, "tmp_table_size") {
		t.Fatalf("young server: %+v", got)
	}
	for _, a := range got {
		if a.Setting == "innodb_buffer_pool_size" && a.Suggest != "1.0 GB" { // min(1.25 GB, half of 2 GB)
			t.Fatalf("pool suggestion %q", a.Suggest)
		}
	}

	// A day later the temporary-table ratio counts; a well-sized pool is not advised.
	old := map[string]int64{"Uptime": 2 * 86400, "Created_tmp_tables": 5000, "Created_tmp_disk_tables": 4000, "Max_used_connections": 5}
	got = tuningRules(old, vars, map[string]int64{"InnoDB": 64 << 20, "MyISAM": 1 << 20, "MyISAM-index": 1 << 20}, ram)
	if !has(got, "tmp_table_size") || has(got, "innodb_buffer_pool_size") || has(got, "key_buffer_size") {
		t.Fatalf("settled server: %+v", got)
	}

	// No RAM figure and no data: nothing divides by zero, nothing is advised about the pool.
	if got = tuningRules(map[string]int64{}, map[string]string{}, map[string]int64{}, 0); has(got, "innodb_buffer_pool_size") {
		t.Fatalf("empty: %+v", got)
	}
}
