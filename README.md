# My Favorite Crypto Protocols in Rust

This is an educational implementation of a couple cryptographic algorithms in Rust ( do not use this for real cryptography please! ).

#Interactive Schnorr in Elliptic Curves

The first protocol I implement here is an Interactive Schnorr ZKP, using elliptic curves via
Ristretto255. I hope to soon build on this protocol to make an oblivious transfer implementation that is 
secure against malicious adversaries, and eventually after that Yao's garbled circuit. 

For now, run the example and tests:

```sh
cargo run --example interactive_schnorr
cargo test
```