package main

// phptracePrependPHP is prepend.php of the PHP tracer (phptrace.go), run as the account user
// before every request of a traced site: by PHP-FPM in deep mode, by lsphp (through the
// site's stub) in both modes. It must never break a site: everything is inside try/catch,
// it uses only PHP 7.4 syntax, and it does nothing unless the trace's end time lies ahead.
//
// Its settings are "until:threshold:flags:spool", from the stub's OTONO_TRACE_CFG
// (LiteSpeed) or the pool's env[OTONO_TRACE] (PHP-FPM). Flags: L writes one line per
// request (time, CPU, memory, status, script: LiteSpeed has no access log), D profiles
// requests slower than the threshold with Excimer when it is loaded. It reads no request
// data except the path and writes only to the account's own spool.
const phptracePrependPHP = `<?php
// Otono Panel PHP tracer: where requests spend their time.
// Loaded through auto_prepend_file only while an administrator traces this site.
(static function () {
    try {
        $cfg = defined('OTONO_TRACE_CFG') ? constant('OTONO_TRACE_CFG') : getenv('OTONO_TRACE');
        if (!is_string($cfg) || (PHP_SAPI !== 'fpm-fcgi' && PHP_SAPI !== 'litespeed')) {
            return;
        }
        $p = explode(':', $cfg, 4);
        if (count($p) !== 4 || (int) $p[0] < time() || $p[3] === '') {
            return;
        }
        $threshold = max(100, (int) $p[1]) / 1000;
        $light = strpos($p[2], 'L') !== false;
        $deep = strpos($p[2], 'D') !== false && class_exists('ExcimerProfiler', false);
        if (!$light && !$deep) {
            return;
        }
        $spool = $p[3];
        $root = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/') . '/';
        $start = microtime(true);
        $cpuMs = static function () {
            // getrusage can be in disable_functions: PHP 7.4 then warns instead of throwing.
            $ru = function_exists('getrusage') ? @getrusage() : false;
            if (!is_array($ru) || !isset($ru['ru_utime.tv_sec'])) {
                return 0;
            }
            return $ru['ru_utime.tv_sec'] * 1000 + intdiv($ru['ru_utime.tv_usec'], 1000) + $ru['ru_stime.tv_sec'] * 1000 + intdiv($ru['ru_stime.tv_usec'], 1000);
        };
        $cpu0 = $cpuMs();
        $prof = null;
        $cprof = null;
        if ($deep) {
            // Two profilers: wall time shows where the request spends its time; CPU time shows
            // which part of that was PHP working. A stack's wall samples minus its CPU samples
            // is time spent waiting (database, network, disk, sleep): Excimer sees only PHP
            // functions, so a wait shows under the PHP function that called mysqli or curl.
            $prof = new ExcimerProfiler();
            $prof->setPeriod(0.01);
            $prof->setEventType(EXCIMER_REAL);
            $prof->setMaxDepth(40);
            $cprof = new ExcimerProfiler();
            $cprof->setPeriod(0.01);
            $cprof->setEventType(EXCIMER_CPU);
            $cprof->setMaxDepth(40);
            $prof->start();
            $cprof->start();
        }
        register_shutdown_function(static function () use ($prof, $cprof, $start, $threshold, $spool, $root, $cpu0, $cpuMs, $light) {
            try {
                if ($prof !== null) {
                    $prof->stop();
                    $cprof->stop();
                }
                $dur = microtime(true) - $start;
                if (!is_dir($spool)) {
                    return;
                }
                $file = $spool . '/' . gmdate('Ymd') . '-' . ((int) @getmypid() % 1000000) . '.jsonl';
                $write = static function ($line) use ($file) {
                    // The agent reads files of up to 1 MiB and lines of up to 256 KB.
                    if (!is_string($line) || strlen($line) > 250000 || (int) @filesize($file) + strlen($line) >= 1000000) {
                        return;
                    }
                    @file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX);
                };
                $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
                $q = strpos($uri, '?');
                if ($q !== false) {
                    $uri = substr($uri, 0, $q);
                }
                $req = [
                    't' => time(),
                    'u' => substr($uri, 0, 255),
                    'm' => substr((string) ($_SERVER['REQUEST_METHOD'] ?? ''), 0, 8),
                    's' => (int) http_response_code(),
                    'd' => (int) round($dur * 1000),
                    'c' => max(0, $cpuMs() - $cpu0),
                    'k' => intdiv(memory_get_peak_usage(true), 1024),
                ];
                $flags = JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
                if ($light) {
                    $write(json_encode($req + ['l' => 1, 'f' => substr((string) ($_SERVER['SCRIPT_FILENAME'] ?? ''), 0, 255)], $flags));
                }
                if ($prof === null || $dur < $threshold) {
                    return;
                }
                // A memory fatal in a shutdown function is not a Throwable: a request near
                // its memory_limit is not profiled.
                $ml = trim((string) @ini_get('memory_limit'));
                $limit = (int) $ml;
                $unit = strtolower(substr($ml, -1));
                if ($unit === 'g') {
                    $limit *= 1073741824;
                } elseif ($unit === 'm') {
                    $limit *= 1048576;
                } elseif ($unit === 'k') {
                    $limit *= 1024;
                }
                if ($limit > 0 && memory_get_usage() > $limit - 16777216) {
                    return;
                }
                $keyOf = static function ($entry) use ($root) {
                    $frames = [];
                    foreach (array_reverse($entry->getTrace()) as $f) {
                        $fn = isset($f['class']) ? $f['class'] . '::' . ($f['function'] ?? '') : ($f['function'] ?? '{main}');
                        if (isset($f['closure_line'])) {
                            $fn = '{closure}';
                        }
                        $file = (string) ($f['file'] ?? '');
                        if ($root !== '/' && strpos($file, $root) === 0) {
                            $file = substr($file, strlen($root));
                        }
                        $frames[] = str_replace([';', '@', "\n"], ['_', '_', ' '], $fn) . '@' . str_replace([';', "\n"], ['_', ' '], $file);
                    }
                    return implode(';', $frames);
                };
                // getEventCount: a sleep folds many timer events into one log entry.
                // Each key is written twice (x and y) and a line may hold 250 KB: new stacks
                // stop at 110 KB of keys, so a rich request still fits instead of being lost.
                $stacks = [];
                $bytes = 0;
                foreach ($prof->getLog() as $entry) {
                    $key = $keyOf($entry);
                    if (!isset($stacks[$key])) {
                        if (count($stacks) >= 1500 || $bytes + strlen($key) > 110000) {
                            continue;
                        }
                        $bytes += strlen($key) + 8;
                    }
                    $stacks[$key] = ($stacks[$key] ?? 0) + $entry->getEventCount();
                }
                $cstacks = [];
                foreach ($cprof->getLog() as $entry) {
                    $key = $keyOf($entry);
                    if (isset($stacks[$key])) {
                        $cstacks[$key] = ($cstacks[$key] ?? 0) + $entry->getEventCount();
                    }
                }
                // (object): an empty array would be [] in JSON, which the agent cannot read as a map.
                $write(json_encode($req + ['x' => (object) $stacks, 'y' => (object) $cstacks], $flags));
            } catch (\Throwable $e) {
            }
        });
    } catch (\Throwable $e) {
    }
})();
`
