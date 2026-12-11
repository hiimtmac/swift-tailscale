#!/usr/bin/env python3
"""Read stored HDR measurements without rounding nanoseconds to microseconds."""
import json
from pathlib import Path
import sys


def median(histogram):
    if histogram["maxValue"] == 0:
        return 0
    wanted = max(1, int(histogram["_totalCount"] * 0.5 + 0.5))
    count = 0
    magnitude = histogram["subBucketHalfCountMagnitude"]
    for index, observations in enumerate(histogram["counts"]):
        count += observations
        if count < wanted:
            continue
        bucket = (index >> magnitude) - 1
        subbucket = (index & ((1 << magnitude) - 1)) + (1 << magnitude)
        if bucket < 0:
            subbucket -= 1 << magnitude
            bucket = 0
        shift = bucket + histogram["unitMagnitude"]
        equivalent_upper_bound = (subbucket << shift) + (1 << shift) - 1
        # Match Histogram.valueAtPercentile: bucket precision can put its upper
        # bound above every observed value, especially for allocation counts.
        minimum = 0 if histogram["counts"][0] else histogram["minNonZeroValue"]
        return max(min(equivalent_upper_bound, histogram["maxValue"]), minimum)
    raise ValueError("Incomplete histogram")


def summarize(path):
    snapshot = json.loads(Path(path).read_text())
    rows = snapshot["results"]
    result = {}
    for key, metrics in zip(rows[::2], rows[1::2]):
        values = {}
        for item in metrics:
            metric = next(iter(item["metric"]))
            h = item["statistics"]["histogram"]
            value = median(h)
            # Equal nonzero extrema do not imply a constant histogram when
            # zero samples are present (for example, one rare allocation).
            if (metric != "wallClock" and not h["counts"][0]
                    and h["maxValue"] == h["minNonZeroValue"]):
                value = h["maxValue"]
            values[metric] = value
            values[metric + "Samples"] = h["_totalCount"]
        result[key["name"]] = values
    return {"baseline": snapshot["baselineName"], "machine": snapshot["machine"], "measurements": result}


if __name__ == "__main__":
    print(json.dumps(summarize(sys.argv[1]), indent=2, sort_keys=True))
