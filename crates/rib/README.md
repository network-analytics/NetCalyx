# RIB

In-memory BGP RIB storage for a BMP collector: attribute interning and
per-router, per-AFI-SAFI containers (`loc-rib` plus the four adj-ribs) with
`Arc` copy-on-write down to the prefix, so a write after a snapshot publish
only copies the one prefix it touches.

Supported so far: the data model (`types`, `attrs`, `interner`, `model`, `peers`) and LPM
lookup (`lookup`). BMP ingestion will be a separate, later addition on top of
this.

## Documentation

- [RIB structure and attribute interning](docs/rib-structure.md)
