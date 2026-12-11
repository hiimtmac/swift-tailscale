#!/usr/bin/env python3
"""Summarize a Linux `perf script`-format profile without rerunning it.

Accepts swift-profile-recorder `/sample` output (`samples.perf`) and
`perf script` text alike. Prints the sampled thread mix, the hottest functions
by self samples (the leaf frame: where the CPU actually was) and by inclusive
samples (anywhere on the stack: what the time was spent underneath), and the
module (binary/library) split. `--collapsed` writes FlameGraph/speedscope
folded stacks. Counts are samples, not time: convert with the sampling
interval, and remember that a sampler only sees what it stopped.
"""
import argparse
from collections import Counter
import re
import sys

HEADER = re.compile(r'^(\S.*?)\s+(?:\d+/)?\d+\s+(?:\[\d+\]\s+)?\d+\.\d+:')
FRAME = re.compile(r'^\s+([0-9a-fA-F]+)\s+(.*?)\s+\((.*)\)\s*$')
OFFSET = re.compile(r'\+0x[0-9a-fA-F]+$')


def samples(lines):
    """Yields (thread, [(symbol, module), ...] leaf first)."""
    thread, stack = None, []
    for line in lines:
        line = line.rstrip('\n')
        if not line.strip():
            if thread is not None and stack:
                yield thread, stack
            thread, stack = None, []
            continue
        frame = FRAME.match(line)
        if frame and thread is not None:
            symbol = OFFSET.sub('', frame.group(2)).strip() or '[unknown]'
            stack.append((symbol, frame.group(3).rsplit('/', 1)[-1]))
            continue
        header = HEADER.match(line)
        if header:
            if thread is not None and stack:
                yield thread, stack
            thread, stack = header.group(1), []
    if thread is not None and stack:
        yield thread, stack


def shorten(symbol, width):
    return symbol if len(symbol) <= width else symbol[:width - 1] + '…'


def table(title, counter, total, limit, width):
    print(f'\n{title}')
    for name, count in counter.most_common(limit):
        print(f'  {100 * count / total:6.2f}%  {count:7d}  {shorten(name, width)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('profile', nargs='+', help='perf-script text files; several are pooled')
    parser.add_argument('--limit', type=int, default=40)
    parser.add_argument('--width', type=int, default=150)
    parser.add_argument('--thread', help='only threads whose name contains this text')
    parser.add_argument('--focus', help='only stacks containing a frame matching this regex; '
                        'inclusive percentages are then relative to those stacks')
    parser.add_argument('--callers', help='print the frames immediately above (calling) this regex')
    parser.add_argument('--collapsed', help='write folded stacks (root;...;leaf count) to this path')
    args = parser.parse_args()
    focus = re.compile(args.focus) if args.focus else None
    callers_of = re.compile(args.callers) if args.callers else None

    threads, selves, inclusive, modules, folded, callers = (Counter() for _ in range(6))
    total = 0
    for path in args.profile:
        with open(path, errors='replace') as source:
            for thread, stack in samples(source):
                if args.thread and args.thread not in thread:
                    continue
                if focus and not any(focus.search(symbol) for symbol, _ in stack):
                    continue
                total += 1
                threads[thread] += 1
                selves[stack[0][0]] += 1
                modules[stack[0][1]] += 1
                for symbol in {symbol for symbol, _ in stack}:
                    inclusive[symbol] += 1
                if callers_of:
                    for index, (symbol, _) in enumerate(stack):
                        if callers_of.search(symbol) and index + 1 < len(stack):
                            callers[stack[index + 1][0]] += 1
                            break
                folded[';'.join(symbol.replace(';', ':') for symbol, _ in reversed(stack))] += 1
    if not total:
        sys.exit('no samples matched; check the file format and filters')
    print(f'{total} samples')
    table('Threads', threads, total, args.limit, args.width)
    table('Modules (self)', modules, total, args.limit, args.width)
    table('Self (leaf frame)', selves, total, args.limit, args.width)
    table('Inclusive (anywhere on the stack)', inclusive, total, args.limit, args.width)
    if callers_of:
        table(f'Immediate callers of /{args.callers}/', callers, total, args.limit, args.width)
    if args.collapsed:
        with open(args.collapsed, 'w') as output:
            for stack, count in folded.items():
                output.write(f'{stack} {count}\n')


if __name__ == '__main__':
    main()
