#!/usr/bin/env python3
"""Correlate media-transfer failures without exposing signed URLs or secrets."""

import argparse
import collections
import json


def load_jsonl(path):
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                rows.append(json.loads(line))
            except (ValueError, TypeError):
                continue
    return rows


def classify_owner(rows):
    transfers = [
        row for row in rows
        if row.get("event") == "media_transfer" and row.get("task_id")
    ]
    complete = collections.defaultdict(list)
    complete_resources_by_task_host = collections.defaultdict(set)
    complete_resources_by_task = collections.defaultdict(set)
    failed = collections.defaultdict(list)

    for row in transfers:
        key = (row.get("task_id"), str(row.get("resource_id")))
        if row.get("result") == "complete" and int(row.get("bytes") or 0) > 0:
            complete[key].append(row)
            complete_resources_by_task_host[
                (row.get("task_id"), row.get("media_host"))
            ].add(str(row.get("resource_id")))
            complete_resources_by_task[row.get("task_id")].add(
                str(row.get("resource_id"))
            )
        elif row.get("result") != "complete":
            failed[key].append(row)

    clusters = []
    for key, items in sorted(failed.items()):
        task_id, resource_id = key
        status = str(items[-1].get("http_status"))
        session_id = items[-1].get("session_id")
        media_host = items[-1].get("media_host")
        connection_peer = items[-1].get("connection_peer")
        first_time = min(str(item.get("time", "")) for item in items)
        has_later_success = any(
            str(item.get("time", "")) > first_time for item in complete.get(key, [])
        )
        if media_host:
            siblings = complete_resources_by_task_host[(task_id, media_host)]
        else:
            siblings = complete_resources_by_task[task_id]
        sibling_success = bool(siblings - {resource_id})
        empty_200 = (
            status == "502"
            and any(str(item.get("initial_upstream_status")) == "200"
                    and int(item.get("bytes") or 0) == 0 for item in items)
        )

        if status == "400" and sibling_success and not has_later_success:
            cause = "plugin_resource_mapping_or_url_generation"
        elif status == "403" and has_later_success:
            cause = "plugin_signed_url_or_pot_stale"
        elif empty_200 and sibling_success:
            cause = "cdn_edge_or_object_empty_200"
        elif status == "403":
            cause = "forbidden_unresolved_plugin_or_cdn"
        elif status == "400":
            cause = "bad_request_unresolved_resource_or_request"
        else:
            cause = "media_delivery_error_unresolved"

        clusters.append({
            "task_id": task_id,
            "session_id": session_id,
            "resource_id": resource_id,
            "status": status,
            "media_host": media_host,
            "connection_peer": connection_peer,
            "failure_attempts": len(items),
            "recovery_attempts_max": max(
                (int(item.get("recovery_attempts") or 0) for item in items),
                default=0,
            ),
            "later_success": has_later_success,
            "sibling_success": sibling_success,
            "cause": cause,
        })

    counts = collections.Counter(row["cause"] for row in clusters)
    return {"failure_clusters": len(clusters), "cause_counts": dict(counts),
            "clusters": clusters}


def classify_client(rows):
    failures = []
    for row in rows:
        if row.get("event") != "failed_job":
            continue
        diagnostic = row.get("diagnostic") or {}
        worker = diagnostic.get("worker_error") or {}
        tail = " ".join(diagnostic.get("output_tail") or [])
        reason = row.get("reason")
        if "No complete media streams" in tail and "HTTP Error 400" in tail:
            cause = "aggregate_after_400_download_classification"
        elif "No complete media streams" in tail and "HTTP Error 403" in tail:
            cause = "aggregate_after_403_download_classification"
        elif "HTTP Error 502" in tail or reason == "bad_gateway":
            cause = "upstream_bad_gateway_or_empty_body"
        elif reason == "media_connection_failed":
            cause = "download_error_classification_requires_upstream_detail"
        else:
            cause = str(reason)
        failures.append({
            "time": row.get("time_utc"),
            "job": row.get("job"),
            "reason": reason,
            "http_status": worker.get("http_status"),
            "public_code": worker.get("public_code"),
            "cause": cause,
        })
    return {
        "failed_jobs": len(failures),
        "cause_counts": dict(collections.Counter(row["cause"] for row in failures)),
        "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner", help="owner soak JSONL")
    parser.add_argument("--failed", help="client failed-jobs JSONL")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not args.owner and not args.failed:
        parser.error("provide --owner and/or --failed")

    output = {}
    if args.owner:
        output["owner"] = classify_owner(load_jsonl(args.owner))
    if args.failed:
        output["client"] = classify_client(load_jsonl(args.failed))

    if args.json:
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return
    if "owner" in output:
        print("OWNER", output["owner"]["failure_clusters"],
              json.dumps(output["owner"]["cause_counts"], ensure_ascii=False))
        for row in output["owner"]["clusters"]:
            print(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
    if "client" in output:
        print("CLIENT", output["client"]["failed_jobs"],
              json.dumps(output["client"]["cause_counts"], ensure_ascii=False))
        for row in output["client"]["failures"]:
            print(json.dumps(row, ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
