#!/usr/bin/env python3
"""Push conduit status metrics to Cloud Monitoring every 60s."""

import http.client
import json
import math
import os
import time
import urllib.request
from dataclasses import dataclass, field

TOKEN = os.environ.get('CONDUIT_API_TOKEN', '')
STATUS_URL = os.environ.get('CONDUIT_STATUS_URL', 'http://127.0.0.1:9091/status')
INTERVAL = int(os.environ.get('METRICS_INTERVAL', '60'))
GCP_PROJECT_ID = os.environ.get('GCP_PROJECT_ID', 'your-project-id')
GCP_LOCATION = os.environ.get('GCP_LOCATION', 'europe-west1-b')

METRICS = {
    'connected_devices': {'name': 'connections', 'type': 'gauge'},
    'messages_processed': {'name': 'messages_total', 'type': 'cumulative'},
    'auth_failures': {'name': 'auth_failures_total', 'type': 'cumulative'},
    'parse_errors': {'name': 'parse_errors_total', 'type': 'cumulative'},
    'influx_flushed': {'name': 'influx_flushed_total', 'type': 'cumulative'},
    'influx_failed': {'name': 'influx_failed_total', 'type': 'cumulative'},
    'registry_entries': {'name': 'registry_entries', 'type': 'gauge'},
}


def format_rfc3339(epoch_secs: int) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch_secs))


def _parse_uptime_secs(data: dict) -> int | None:
    raw = data.get('uptime_secs')
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    if not math.isfinite(raw) or raw < 0:
        return None
    return int(raw)


def _extract_cumulative_values(data: dict) -> dict[str, int]:
    return {
        status_key: int(data[status_key])
        for status_key, cfg in METRICS.items()
        if cfg['type'] == 'cumulative' and status_key in data
    }


@dataclass
class CumulativeState:
    """Tracks the anchored Cloud Monitoring startTime for CUMULATIVE metrics."""

    start_epoch: int | None = None
    last_uptime_secs: int | None = None
    last_end_epoch: int | None = None
    last_cumulative_values: dict[str, int] = field(default_factory=dict)

    def _has_counter_dropped(self, current: dict[str, int]) -> bool:
        return any(
            key in self.last_cumulative_values
            and value < self.last_cumulative_values[key]
            for key, value in current.items()
        )

    def _reanchor_after_uptime_drop(
        self,
        uptime: int,
        now_epoch: int,
        prev_start: int,
        prev_end: int,
    ) -> int:
        candidate = min(now_epoch - uptime, now_epoch - 1)
        if candidate <= prev_start:
            candidate = min(max(prev_start + 1, prev_end), now_epoch - 1)
        return candidate

    def _reanchor_after_counter_drop(
        self,
        uptime: int | None,
        now_epoch: int,
        prev_start: int,
        prev_end: int,
    ) -> int:
        candidate = (
            max(now_epoch - uptime, prev_end) if uptime is not None else prev_end
        )
        candidate = min(candidate, now_epoch - 1)
        if candidate <= prev_start:
            candidate = min(prev_start + 1, now_epoch - 1)
        return candidate

    def _record_scrape(
        self,
        start_epoch: int,
        uptime: int | None,
        now_epoch: int,
        current_cumulative: dict[str, int],
        *,
        reset: bool,
    ) -> int:
        self.start_epoch = start_epoch
        if uptime is not None:
            self.last_uptime_secs = uptime
        self.last_end_epoch = now_epoch
        if reset:
            self.last_cumulative_values = current_cumulative
        else:
            self.last_cumulative_values.update(current_cumulative)
        return start_epoch

    def resolve_start_epoch(
        self,
        data: dict,
        now_epoch: int,
        interval: int = INTERVAL,
    ) -> int:
        uptime = _parse_uptime_secs(data)
        current_cumulative = _extract_cumulative_values(data)

        if self.start_epoch is None:
            initial_start = (
                min(now_epoch - uptime, now_epoch - 1)
                if uptime is not None
                else now_epoch - max(interval, 1)
            )
            return self._record_scrape(
                initial_start,
                uptime,
                now_epoch,
                current_cumulative,
                reset=True,
            )

        prev_start = self.start_epoch
        prev_end = (
            self.last_end_epoch if self.last_end_epoch is not None else now_epoch - 1
        )
        reset = False

        if (
            uptime is not None
            and self.last_uptime_secs is not None
            and uptime < self.last_uptime_secs
        ):
            new_start = self._reanchor_after_uptime_drop(
                uptime, now_epoch, prev_start, prev_end
            )
            reset = True
        elif self._has_counter_dropped(current_cumulative):
            new_start = self._reanchor_after_counter_drop(
                uptime, now_epoch, prev_start, prev_end
            )
            reset = True
        else:
            new_start = min(prev_start, now_epoch - 1)

        return self._record_scrape(
            new_start,
            uptime,
            now_epoch,
            current_cumulative,
            reset=reset,
        )


_DEFAULT_STATE = CumulativeState()


def build_time_series(
    data: dict,
    now_epoch: int,
    state: CumulativeState,
    interval: int = INTERVAL,
    project_id: str = GCP_PROJECT_ID,
    location: str = GCP_LOCATION,
) -> list[dict]:
    now_int = int(now_epoch)
    start_int = state.resolve_start_epoch(data, now_int, interval=interval)
    now_str = format_rfc3339(now_int)
    start_str = format_rfc3339(start_int)
    series: list[dict] = []

    for status_key, cfg in METRICS.items():
        if status_key not in data:
            continue
        value = data[status_key]
        is_cumulative = cfg['type'] == 'cumulative'
        point_interval = (
            {'startTime': start_str, 'endTime': now_str}
            if is_cumulative
            else {'endTime': now_str}
        )

        series.append(
            {
                'metric': {
                    'type': f'custom.googleapis.com/openwatt/conduit/{cfg["name"]}',
                    'labels': {'instance': 'conduit-prod'},
                },
                'resource': {
                    'type': 'generic_task',
                    'labels': {
                        'project_id': project_id,
                        'location': location,
                        'namespace': 'openwatt',
                        'job': 'conduit',
                        'task_id': 'conduit-vm',
                    },
                },
                'metricKind': 'GAUGE' if cfg['type'] == 'gauge' else 'CUMULATIVE',
                'valueType': 'INT64',
                'points': [
                    {
                        'interval': point_interval,
                        'value': {'int64Value': int(value)},
                    }
                ],
            }
        )

    return series


def get_status() -> dict:
    req = urllib.request.Request(
        STATUS_URL,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def get_token() -> str:
    try:
        req = urllib.request.Request(
            'http://metadata.google.internal/computeMetadata/v1/instance/'
            'service-accounts/default/token'
            '?scopes=https://www.googleapis.com/auth/cloud-platform',
            headers={'Metadata-Flavor': 'Google'},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())['access_token']
    except (
        OSError,
        http.client.HTTPException,
        json.JSONDecodeError,
        KeyError,
        ValueError,
    ):
        return ''


def push_metrics(
    data: dict,
    gcp_token: str,
    state: CumulativeState | None = None,
    now_epoch: int | None = None,
) -> None:
    if not gcp_token:
        return

    tracker = state if state is not None else _DEFAULT_STATE
    now_int = int(time.time()) if now_epoch is None else int(now_epoch)
    now_str = format_rfc3339(now_int)
    series = build_time_series(data, now_int, tracker)

    body = json.dumps({'timeSeries': series}).encode()
    req = urllib.request.Request(
        f'https://monitoring.googleapis.com/v3/projects/{GCP_PROJECT_ID}/timeSeries',
        data=body,
        method='POST',
        headers={
            'Authorization': f'Bearer {gcp_token}',
            'Content-Type': 'application/json',
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                print(f'[{now_str}] pushed {len(series)} metrics')
            else:
                print(f'[{now_str}] error: {resp.status} {resp.read()[:200]}')
    except (OSError, http.client.HTTPException, ValueError) as e:
        print(f'[{now_str}] push failed: {e}')


def main() -> None:
    print('conduit-metrics sidecar started')
    state = CumulativeState()
    while True:
        try:
            data = get_status()
            token = get_token()
            push_metrics(data, token, state=state)
        except Exception as e:  # noqa: BLE001 - keep sidecar loop alive
            print(f'[{time.strftime("%H:%M:%S")}] scrape error: {e}')
        time.sleep(INTERVAL)


if __name__ == '__main__':
    main()
