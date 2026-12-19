"""Unit tests for scripts/conduit-metrics.py (AC-1)."""

import ast
import sys
import unittest
from importlib import util as importlib_util
from pathlib import Path
from unittest import mock


def _load_conduit_metrics():
    script_path = (
        Path(__file__).resolve().parent.parent / 'scripts' / 'conduit-metrics.py'
    )
    spec = importlib_util.spec_from_file_location('conduit_metrics', script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'Unable to load module spec from {script_path}')
    module = importlib_util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cm = _load_conduit_metrics()

CUMULATIVE_METRIC_TYPES = {
    'custom.googleapis.com/openwatt/conduit/messages_total',
    'custom.googleapis.com/openwatt/conduit/auth_failures_total',
    'custom.googleapis.com/openwatt/conduit/parse_errors_total',
    'custom.googleapis.com/openwatt/conduit/influx_flushed_total',
    'custom.googleapis.com/openwatt/conduit/influx_failed_total',
}

GAUGE_METRIC_TYPES = {
    'custom.googleapis.com/openwatt/conduit/connections',
    'custom.googleapis.com/openwatt/conduit/registry_entries',
}


def _sample_status(
    *,
    uptime_secs=1000,
    messages=500,
    auth_failures=2,
    parse_errors=1,
    influx_flushed=490,
    influx_failed=0,
    connected=25,
    registry=300,
    include_uptime=True,
) -> dict:
    payload = {
        'connected_devices': connected,
        'messages_processed': messages,
        'auth_failures': auth_failures,
        'parse_errors': parse_errors,
        'influx_flushed': influx_flushed,
        'influx_failed': influx_failed,
        'registry_entries': registry,
    }
    if include_uptime:
        payload['uptime_secs'] = uptime_secs
    return payload


def _extract_intervals(series: list[dict]) -> tuple[dict[str, dict], dict[str, dict]]:
    cumulative: dict[str, dict] = {}
    gauges: dict[str, dict] = {}
    for entry in series:
        metric_type = entry['metric']['type']
        interval = entry['points'][0]['interval']
        if entry['metricKind'] == 'CUMULATIVE':
            cumulative[metric_type] = interval
        else:
            gauges[metric_type] = interval
    return cumulative, gauges


class TestConduitMetrics(unittest.TestCase):
    def test_ac1_1_steady_scrapes_keep_starttime_constant_despite_jitter(self):
        state = cm.CumulativeState()

        # First scrape at t=1_700_001_000, uptime=1000 -> anchored boot=1_700_000_000
        t1 = 1_700_001_000
        s1 = cm.build_time_series(
            _sample_status(uptime_secs=1000, messages=100, parse_errors=1),
            now_epoch=t1,
            state=state,
        )
        cum1, _ = _extract_intervals(s1)
        self.assertEqual(set(cum1.keys()), CUMULATIVE_METRIC_TYPES)
        expected_start = cm.format_rfc3339(1_700_000_000)
        for interval in cum1.values():
            self.assertEqual(interval['startTime'], expected_start)
            self.assertEqual(interval['endTime'], cm.format_rfc3339(t1))
            self.assertLess(interval['startTime'], interval['endTime'])

        # Subsequent scrapes with +/-1..2s sleep/truncation jitter in uptime_secs
        scrapes = [
            (t1 + 60, 1059, 250, 2),
            (t1 + 121, 1122, 410, 2),
            (t1 + 180, 1179, 600, 3),
        ]
        for now_epoch, uptime, messages, parse_errors in scrapes:
            series = cm.build_time_series(
                _sample_status(
                    uptime_secs=uptime,
                    messages=messages,
                    parse_errors=parse_errors,
                ),
                now_epoch=now_epoch,
                state=state,
            )
            cum, _ = _extract_intervals(series)
            for interval in cum.values():
                self.assertEqual(interval['startTime'], expected_start)
                self.assertEqual(interval['endTime'], cm.format_rfc3339(now_epoch))
                self.assertLess(interval['startTime'], interval['endTime'])

    def test_ac1_2_gauge_metrics_omit_starttime(self):
        state = cm.CumulativeState()
        now_epoch = 1_700_001_000
        series = cm.build_time_series(
            _sample_status(uptime_secs=500),
            now_epoch=now_epoch,
            state=state,
        )
        _, gauges = _extract_intervals(series)
        self.assertEqual(set(gauges.keys()), GAUGE_METRIC_TYPES)
        for interval in gauges.values():
            self.assertEqual(interval, {'endTime': cm.format_rfc3339(now_epoch)})
            self.assertNotIn('startTime', interval)

    def test_ac1_3_process_restart_via_uptime_drop_reanchors_and_holds(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        s1 = cm.build_time_series(
            _sample_status(uptime_secs=900, messages=5000, parse_errors=40),
            now_epoch=t1,
            state=state,
        )
        cum1, _ = _extract_intervals(s1)
        first_start = next(iter(cum1.values()))['startTime']
        self.assertEqual(first_start, cm.format_rfc3339(t1 - 900))

        # Conduit restarted 12s before t2
        t2 = t1 + 60
        s2 = cm.build_time_series(
            _sample_status(uptime_secs=12, messages=30, parse_errors=0),
            now_epoch=t2,
            state=state,
        )
        cum2, _ = _extract_intervals(s2)
        second_start = next(iter(cum2.values()))['startTime']
        self.assertEqual(second_start, cm.format_rfc3339(t2 - 12))
        self.assertGreater(second_start, first_start)
        self.assertLess(second_start, cm.format_rfc3339(t2))
        for interval in cum2.values():
            self.assertEqual(interval['startTime'], second_start)

        # Next steady scrape holds the new startTime constant (even with +1s jitter)
        t3 = t2 + 60
        s3 = cm.build_time_series(
            _sample_status(uptime_secs=73, messages=200, parse_errors=0),
            now_epoch=t3,
            state=state,
        )
        cum3, _ = _extract_intervals(s3)
        for interval in cum3.values():
            self.assertEqual(interval['startTime'], second_start)
            self.assertEqual(interval['endTime'], cm.format_rfc3339(t3))

    def test_ac1_4_defensive_counter_drop_without_uptime_drop_reanchors(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        s1 = cm.build_time_series(
            _sample_status(uptime_secs=10, messages=500, parse_errors=5),
            now_epoch=t1,
            state=state,
        )
        cum1, _ = _extract_intervals(s1)
        first_start = next(iter(cum1.values()))['startTime']

        # Fast restart right after t1: at t1+60, uptime_secs=55 >= 10,
        # but messages_processed dropped from 500 -> 120.
        t2 = t1 + 60
        s2 = cm.build_time_series(
            _sample_status(uptime_secs=55, messages=120, parse_errors=0),
            now_epoch=t2,
            state=state,
        )
        cum2, _ = _extract_intervals(s2)
        second_start = next(iter(cum2.values()))['startTime']
        self.assertGreater(second_start, first_start)
        self.assertLess(second_start, cm.format_rfc3339(t2))
        self.assertEqual(second_start, cm.format_rfc3339(t2 - 55))

        # Subsequent steady scrape keeps second_start
        t3 = t2 + 60
        s3 = cm.build_time_series(
            _sample_status(uptime_secs=115, messages=240, parse_errors=0),
            now_epoch=t3,
            state=state,
        )
        cum3, _ = _extract_intervals(s3)
        for interval in cum3.values():
            self.assertEqual(interval['startTime'], second_start)

    def test_ac1_5_uptime_zero_enforces_strict_start_less_than_end(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        s1 = cm.build_time_series(
            _sample_status(uptime_secs=0, messages=0, parse_errors=0),
            now_epoch=t1,
            state=state,
        )
        cum1, _ = _extract_intervals(s1)
        expected_start = cm.format_rfc3339(t1 - 1)
        for interval in cum1.values():
            self.assertEqual(interval['startTime'], expected_start)
            self.assertEqual(interval['endTime'], cm.format_rfc3339(t1))
            self.assertLess(interval['startTime'], interval['endTime'])

        # Restart straight to uptime_secs == 0 also satisfies start < end
        t2 = t1 + 60
        cm.build_time_series(
            _sample_status(uptime_secs=60, messages=50),
            now_epoch=t2,
            state=state,
        )
        t3 = t2 + 60
        s3 = cm.build_time_series(
            _sample_status(uptime_secs=0, messages=0),
            now_epoch=t3,
            state=state,
        )
        cum3, _ = _extract_intervals(s3)
        for interval in cum3.values():
            self.assertEqual(interval['startTime'], cm.format_rfc3339(t3 - 1))
            self.assertLess(interval['startTime'], interval['endTime'])

    def test_ac1_5_missing_or_invalid_uptime_anchors_and_holds_steady(self):
        for bad_uptime in [None, 'bad', -10, True, float('nan'), float('inf')]:
            state = cm.CumulativeState()
            t1 = 1_700_001_000
            data1 = _sample_status(
                uptime_secs=bad_uptime,
                include_uptime=(bad_uptime is not None),
                messages=100,
            )
            s1 = cm.build_time_series(data1, now_epoch=t1, state=state, interval=60)
            cum1, _ = _extract_intervals(s1)
            start1 = next(iter(cum1.values()))['startTime']
            self.assertEqual(start1, cm.format_rfc3339(t1 - 60))
            self.assertLess(start1, cm.format_rfc3339(t1))

            # Steady scrape without uptime holds startTime identical
            t2 = t1 + 60
            data2 = _sample_status(
                uptime_secs=bad_uptime,
                include_uptime=(bad_uptime is not None),
                messages=200,
            )
            s2 = cm.build_time_series(data2, now_epoch=t2, state=state, interval=60)
            cum2, _ = _extract_intervals(s2)
            for interval in cum2.values():
                self.assertEqual(interval['startTime'], start1)

            # Counter drop without uptime still re-anchors
            t3 = t2 + 60
            data3 = _sample_status(
                uptime_secs=bad_uptime,
                include_uptime=(bad_uptime is not None),
                messages=10,
            )
            s3 = cm.build_time_series(data3, now_epoch=t3, state=state, interval=60)
            cum3, _ = _extract_intervals(s3)
            start3 = next(iter(cum3.values()))['startTime']
            self.assertGreater(start3, start1)
            self.assertLess(start3, cm.format_rfc3339(t3))

    def test_backward_ntp_clock_step_enforces_start_less_than_end(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        cm.build_time_series(
            _sample_status(uptime_secs=10, messages=100),
            now_epoch=t1,
            state=state,
        )
        self.assertEqual(state.start_epoch, t1 - 10)

        # NTP steps wall clock backward before anchored start_epoch
        t2 = t1 - 30
        s2 = cm.build_time_series(
            _sample_status(uptime_secs=70, messages=200),
            now_epoch=t2,
            state=state,
        )
        cum2, _ = _extract_intervals(s2)
        for interval in cum2.values():
            self.assertEqual(interval['startTime'], cm.format_rfc3339(t2 - 1))
            self.assertLess(interval['startTime'], interval['endTime'])

    def test_push_metrics_preserves_anchor_across_empty_token_and_post_failure(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000

        with mock.patch.object(cm.urllib.request, 'urlopen') as mock_open:
            mock_resp = mock.MagicMock()
            mock_resp.status = 200
            mock_open.return_value.__enter__.return_value = mock_resp

            cm.push_metrics(
                _sample_status(uptime_secs=500, messages=100),
                gcp_token='tok-1',
                state=state,
                now_epoch=t1,
            )
            anchored = state.start_epoch
            self.assertEqual(anchored, t1 - 500)

            # Empty token: no request, anchor unchanged
            mock_open.reset_mock()
            cm.push_metrics(
                _sample_status(uptime_secs=560, messages=200),
                gcp_token='',
                state=state,
                now_epoch=t1 + 60,
            )
            mock_open.assert_not_called()
            self.assertEqual(state.start_epoch, anchored)

            # Transient HTTP failure: anchor still intact
            mock_open.side_effect = OSError('temporary network failure')
            cm.push_metrics(
                _sample_status(uptime_secs=620, messages=300),
                gcp_token='tok-2',
                state=state,
                now_epoch=t1 + 120,
            )
            self.assertEqual(state.start_epoch, anchored)

    def test_ac1_3_restart_when_candidate_not_newer_advances_starttime(self):
        # Edge case: uptime_dropped triggers while candidate <= prev_start
        # (e.g., clock stepped back slightly across a restart:
        # now - uptime <= prev_start).
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        cm.build_time_series(
            _sample_status(uptime_secs=100, messages=500),
            now_epoch=t1,
            state=state,
        )
        self.assertEqual(state.start_epoch, t1 - 100)

        # At t2 = t1 - 5 with uptime = 99 (< 100), candidate = t1 - 104 <= prev_start.
        # Must advance past prev_start while keeping startTime < endTime
        # (t1 - 6 < t1 - 5).
        s2 = cm.build_time_series(
            _sample_status(uptime_secs=99, messages=10),
            now_epoch=t1 - 5,
            state=state,
        )
        cum2, _ = _extract_intervals(s2)
        expected_new_start = cm.format_rfc3339(t1 - 6)
        for interval in cum2.values():
            self.assertEqual(interval['startTime'], expected_new_start)
            self.assertLess(interval['startTime'], interval['endTime'])
        self.assertGreater(state.start_epoch, t1 - 100)

        # Subsequent steady scrape holds the new startTime constant.
        s3 = cm.build_time_series(
            _sample_status(uptime_secs=115, messages=100),
            now_epoch=t1 + 10,
            state=state,
        )
        cum3, _ = _extract_intervals(s3)
        for interval in cum3.values():
            self.assertEqual(interval['startTime'], expected_new_start)

    def test_ac1_4_secondary_counter_drop_and_clock_skew_clamp(self):
        # Only parse_errors drops (while messages_processed and uptime increase),
        # and now_epoch - uptime < prev_end -> clamps to prev_end.
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        cm.build_time_series(
            _sample_status(uptime_secs=20, messages=50, parse_errors=10),
            now_epoch=t1,
            state=state,
        )
        first_start = state.start_epoch
        self.assertEqual(first_start, t1 - 20)

        # t2 = t1 + 60, uptime=65 (now - uptime = t1 - 5 < prev_end=t1),
        # messages_processed increased 50->80, but parse_errors dropped 10->1.
        t2 = t1 + 60
        s2 = cm.build_time_series(
            _sample_status(uptime_secs=65, messages=80, parse_errors=1),
            now_epoch=t2,
            state=state,
        )
        cum2, _ = _extract_intervals(s2)
        second_start = next(iter(cum2.values()))['startTime']
        # Clamped to prev_end (t1) because max(t1 - 5, t1) == t1
        self.assertEqual(second_start, cm.format_rfc3339(t1))
        self.assertGreater(state.start_epoch, first_start)
        self.assertLess(second_start, cm.format_rfc3339(t2))

    def test_ac1_5_float_uptime_secs_truncates_to_int(self):
        state = cm.CumulativeState()
        t1 = 1_700_001_000
        s1 = cm.build_time_series(
            _sample_status(uptime_secs=123.9, messages=10),
            now_epoch=t1,
            state=state,
        )
        cum1, _ = _extract_intervals(s1)
        for interval in cum1.values():
            self.assertEqual(interval['startTime'], cm.format_rfc3339(t1 - 123))

    def test_ac1_6_script_uses_stdlib_only(self):
        script_path = (
            Path(__file__).resolve().parent.parent / 'scripts' / 'conduit-metrics.py'
        )
        tree = ast.parse(script_path.read_text(encoding='utf-8'))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
        non_stdlib = sorted(imported - sys.stdlib_module_names)
        self.assertEqual(
            non_stdlib,
            [],
            f'scripts/conduit-metrics.py must use stdlib only, found: {non_stdlib}',
        )


if __name__ == '__main__':
    unittest.main()
