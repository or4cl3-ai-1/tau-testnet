"""Reproducible measurement: over-inclusive output-stream detection.

Compares any-oN-token detection (active_rules.output_streams) with
comparison-adjacent detection (oN immediately left of '=') on a named
corpus, and -- because a downgrade needs two units sharing a stream
on one chain -- forms pairs explicitly:

1. Per-text: streams found by any-token but not comparison-adjacent.
2. Paired co-location: every ordered pair of distinct corpus texts
   placed on one chain (earlier, later); a pair is an extra
   downgrade if they share a stream under any-token detection but
   not under comparison-adjacent detection.
3. Whole-corpus chain: all texts in corpus order on one chain;
   earlier units downgraded (share a stream with any later unit)
   under each detection.

Corpus: Bounty 01 candidate texts (candidate-texts.jsonl from
or4cl3-ai-1/tau-b01-cost-evidence; pass its path) plus this repo's
rules/*.tau and genesis*.tau. scripts/stream_corpus_manifest.json
pins name+sha256 of every text measured.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from active_rules import output_streams  # noqa: E402

_ADJACENT = re.compile(
    r"\bo(\d+)\s*(?:\[[^\]]*\])?\s*(?::[a-z]+\[[^\]]*\])?\s*=(?!=)")


def adjacent_streams(text):
    return {f"o{n}" for n in _ADJACENT.findall(text or "")}


def load_corpus(jsonl_path):
    corpus = []
    for line in Path(jsonl_path).read_text().splitlines():
        if line.strip():
            row = json.loads(line)
            corpus.append((row["name"], row["text"]))
    root = Path(__file__).resolve().parent.parent
    for path in sorted(root.glob("rules/*.tau")) + \
            sorted(root.glob("genesis*.tau")):
        corpus.append((str(path.relative_to(root)), path.read_text()))
    return corpus


def main():
    corpus = load_corpus(sys.argv[1])
    manifest = [{"name": name,
                 "sha256": hashlib.sha256(text.encode()).hexdigest()}
                for name, text in corpus]
    out = Path(__file__).with_name("stream_corpus_manifest.json")
    out.write_text(json.dumps(manifest, indent=1) + "\n")

    any_sets = [set(output_streams(t)) for _, t in corpus]
    adj_sets = [adjacent_streams(t) for _, t in corpus]
    per_text_diff = sum(1 for a, b in zip(any_sets, adj_sets) if a != b)

    pairs_total = pairs_shared_any = pairs_extra = 0
    for i in range(len(corpus)):
        for j in range(len(corpus)):
            if i == j:
                continue
            pairs_total += 1
            if any_sets[i] & any_sets[j]:
                pairs_shared_any += 1
                if not (adj_sets[i] & adj_sets[j]):
                    pairs_extra += 1

    def downgraded(sets):
        return sum(1 for i in range(len(sets))
                   if any(sets[i] & sets[j]
                          for j in range(i + 1, len(sets))))
    print(json.dumps({
        "texts": len(corpus),
        "per_text_stream_diff": per_text_diff,
        "ordered_pairs": pairs_total,
        "pairs_sharing_stream_any_token": pairs_shared_any,
        "pairs_extra_downgrade_vs_adjacent": pairs_extra,
        "whole_chain_downgraded_any_token": downgraded(any_sets),
        "whole_chain_downgraded_adjacent": downgraded(adj_sets),
    }, indent=1))


if __name__ == "__main__":
    main()
