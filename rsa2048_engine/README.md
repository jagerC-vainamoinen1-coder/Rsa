# RSA-2048 Fixed-Path & Verification Engine (Termux / ARM64)

Riippuvuudeton, natiivi Rust-toteutus RSA-2048 CRT -laskennalle kiinteän koon 64-bittisillä sanaketjuilla (`[u64; 16]` ja `[u64; 32]`), vakioaikaisella `0u64.wrapping_sub(borrow)` -tyhjiötäytöllä sekä Montgomery CIOS REDC + Montgomery Ladder -potenssiinkorotuksella.

## Kääntäminen Termuxissa (ARM64)

```bash
pkg install rust
cd rsa2048_engine
cargo test
cargo build --release
./target/release/rsa2048_engine --profile vacuum --group all --iterations 100
```

## JSON-raportti ja virheinjektio

```bash
./target/release/rsa2048_engine --profile normal --group 1,2,3,4,5 --fault m2 --fault-bit 42 --format json
```
