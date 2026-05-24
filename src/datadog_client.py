from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

_MAX_LOG_LINES = 200
_MAX_LOG_CHARS = 8000


class DatadogClient:
    def __init__(self) -> None:
        from datadog_api_client import Configuration

        config = Configuration()
        config.api_key["apiKeyAuth"] = os.environ["DATADOG_API_KEY"]
        config.api_key["appKeyAuth"] = os.environ["DATADOG_APP_KEY"]
        config.server_variables["site"] = os.environ.get("DATADOG_SITE", "datadoghq.com")
        self._config = config

    def get_logs(self, service_name: str, minutes: int) -> str:
        from datadog_api_client import ApiClient
        from datadog_api_client.v2.api.logs_api import LogsApi
        from datadog_api_client.v2.model.logs_list_request import LogsListRequest
        from datadog_api_client.v2.model.logs_list_request_page import LogsListRequestPage
        from datadog_api_client.v2.model.logs_query_filter import LogsQueryFilter
        from datadog_api_client.v2.model.logs_sort import LogsSort

        now = datetime.now(timezone.utc)
        from_time = now - timedelta(minutes=minutes)

        request = LogsListRequest(
            filter=LogsQueryFilter(
                query=f"service:{service_name}",
                _from=from_time.isoformat(),
                to=now.isoformat(),
            ),
            sort=LogsSort.TIMESTAMP_ASCENDING,
            page=LogsListRequestPage(limit=_MAX_LOG_LINES),
        )

        try:
            with ApiClient(self._config) as api_client:
                api = LogsApi(api_client)
                response = api.list_logs(body=request)

            lines: list[str] = []
            for log in response.data or []:
                attrs = log.attributes
                ts = getattr(attrs, "timestamp", "")
                status = getattr(attrs, "status", "info")
                message = getattr(attrs, "message", "")
                lines.append(f"[{ts}] [{status}] {message}")

            result = "\n".join(lines)
            if len(result) > _MAX_LOG_CHARS:
                result = result[-_MAX_LOG_CHARS:]
            return result or "(no logs found)"
        except Exception as exc:
            logger.warning("Failed to fetch logs for %s: %s", service_name, exc)
            return f"(log fetch failed: {exc})"

    def get_metrics(self, service_name: str, minutes: int) -> str:
        from datadog_api_client import ApiClient
        from datadog_api_client.v1.api.metrics_api import MetricsApi

        now = datetime.now(timezone.utc)
        from_ts = int((now - timedelta(minutes=minutes)).timestamp())
        to_ts = int(now.timestamp())

        queries = {
            "error_rate": f"avg:trace.error.rate{{service:{service_name}}}",
            "p99_latency_ms": f"p99:trace.duration{{service:{service_name}}} / 1000000",
            "request_rate": f"sum:trace.request.hits{{service:{service_name}}}.as_rate()",
        }

        results: list[str] = []
        try:
            with ApiClient(self._config) as api_client:
                api = MetricsApi(api_client)
                for metric_name, query in queries.items():
                    try:
                        response = api.query_metrics(
                            _from=from_ts,
                            to=to_ts,
                            query=query,
                        )
                        series = (response.series or [])
                        if not series:
                            results.append(f"{metric_name}: no data")
                            continue

                        points = series[0].pointlist or []
                        values = [p[1] for p in points if p[1] is not None]
                        if not values:
                            results.append(f"{metric_name}: no data")
                            continue

                        avg = sum(values) / len(values)
                        peak = max(values)
                        results.append(f"{metric_name}: avg={avg:.2f} peak={peak:.2f}")
                    except Exception as exc:
                        logger.warning("Failed to fetch metric %s: %s", metric_name, exc)
                        results.append(f"{metric_name}: fetch failed")
        except Exception as exc:
            logger.warning("Failed to initialize metrics client: %s", exc)
            return f"(metrics fetch failed: {exc})"

        return "\n".join(results) or "(no metrics found)"
