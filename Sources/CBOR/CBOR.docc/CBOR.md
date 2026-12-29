# ``CBOR``

A small CBOR parser and canonical encoder, shared by the message formats that Go encodes with `fxamacker/cbor`.

## Overview

``CBORItem`` parses exactly one RFC 8949 item, and ``CBOREncoder`` writes shortest-form, definite-length items. Both reproduce `fxamacker/cbor` v2.9.3.

Go configures that library differently for each format, so ``CBORDecodingOptions`` has no defaults: Tailcat addresses accept tags and indefinite lengths, and Tailnet Lock messages forbid both and nest less deeply. Turning items into fields also stays with each format, because rules such as duplicate keys differ: Tailcat keeps the first, and Tailnet Lock rejects the message.

## Topics

- ``CBORItem``
- ``CBORDecodingOptions``
- ``CBOREncoder``
- ``CBORError``
