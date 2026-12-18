# RIB

In-memory BGP RIB storage for a BMP collector: attribute interning and
per-router, per-AFI-SAFI containers (`loc-rib` plus the four adj-ribs) with
`Arc` copy-on-write down to the prefix, so a write after a snapshot publish
only copies the one prefix it touches.

The crate provides the data model, LPM lookup, and synchronous BMP ingestion.

## Documentation

- [RIB structure and attribute interning](docs/rib-structure.md)
- [BMP ingestion](docs/ingestion.md)
