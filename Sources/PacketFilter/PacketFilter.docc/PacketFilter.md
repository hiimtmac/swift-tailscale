# ``PacketFilter``

Packet filter rule values, map and compiled evaluators, and named ruleset updates, ported from tailscale-rs `ts_packetfilter`, `ts_packetfilter_state` and `ts_bart_packetfilter`.

## Topics

### Articles

- <doc:PacketFilterRules>
- <doc:PacketFilterEvaluation>

### Rule values

- ``Rule``
- ``Ruleset``
- ``SrcMatch``
- ``DstMatch``
- ``PortRange``
- ``IpProto``
- ``PacketInfo``

### Evaluation

- ``Filter``
- ``FilterStorage``
- ``MapFilter``
- ``BartFilter``
- ``DropAllFilter``
- ``CheckingFilter``
- ``FilterCheckMismatch``
- ``FilterUpdate``
- ``PortTrie``
