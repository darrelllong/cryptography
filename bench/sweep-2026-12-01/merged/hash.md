### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 462.8 | 1.932 | 50 | 797 | 7.335 | 64 | 797.4 | 7.539 | 50 |
| sha1 | 160 | 169.3 | 0.8303 | 107 | 425.5 | 6.711 | 50 | 470.5 | 6.251 | 50 |
| ripemd160 | 160 | 114 | 0.6618 | 50 | 424.6 | 6.958 | 50 | 452.4 | 7.494 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 161.1 | 1.036 | 50 | 343.1 | 2.446 | 100 | 386.9 | 2.705 | 71 |
| sha256 | 256 | 160.7 | 1.199 | 66 | 343.1 | 2.397 | 100 | 386.5 | 3.724 | 50 |
| sha384 | 384 | 243 | 1.551 | 100 | 509.4 | 7.308 | 50 | 599.1 | 9.288 | 50 |
| sha512 | 512 | 242.9 | 2.214 | 84 | 508.3 | 9.693 | 50 | 602.4 | 4.205 | 50 |
| sha512_224 | 224 | 243.5 | 2.229 | 50 | 507.6 | 8.497 | 50 | 602.8 | 4.7 | 50 |
| sha512_256 | 256 | 243.6 | 2.429 | 50 | 507.9 | 10.07 | 50 | 598.5 | 9.699 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 281.9 | 4.2 | 50 | 965.7 | 26.12 | 50 | 644.2 | 10.28 | 50 |
| sha3_256 | 256 | 265.8 | 3.751 | 50 | 914.3 | 23.63 | 50 | 617.1 | 5.981 | 50 |
| sha3_384 | 384 | 205.9 | 1.636 | 50 | 706.9 | 18.15 | 50 | 470.4 | 4.865 | 50 |
| sha3_512 | 512 | 143.4 | 0.7908 | 50 | 489.8 | 7.661 | 50 | 327.1 | 1.798 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 323.9 | 4.666 | 50 | 1126 | 31.31 | 50 | 762.2 | 8.547 | 50 |
| shake256 | xof | 267.1 | 2.163 | 54 | 921.5 | 27.34 | 50 | 611.4 | 24.33 | 50 |
