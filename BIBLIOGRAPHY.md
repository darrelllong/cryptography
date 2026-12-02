# Bibliography

Sources for the algorithms implemented in [cryptography](README.md). Use
[SPECIFICATIONS.md](SPECIFICATIONS.md) to find the **particular revision,
implemented scope and test** associated with an algorithm; use
[ANALYSIS.md](ANALYSIS.md) to find the arithmetic and representation choices.
The citation collection is broader than the implemented API.

## How to use these sources

A specification defines the intended function and input rules. A construction
paper explains its mathematics. A test-vector document supplies selected
expected results, while a cryptanalysis paper describes an attack model and
its limits. Agreement with an independently executed reference implementation
is interoperability evidence; it does not turn that implementation into the
normative specification. These roles are kept separate in the coverage map.

Local filenames preserve editions and formats. Inclusion does not say that an
old standard is suitable for a new protocol or that a draft is a final standard.
When citing a particular implementation claim, include the document's section
or algorithm and the source/test that implements it. BibTeX entries below are
citation metadata; their presence alone does not establish conformance.

## Local copies

The inventory covers every regular file under [pubs](pubs/), grouped by subject.
It includes text and test-data copies as well as PDFs. `scripts/check_docs.py`
checks both link targets and inventory completeness. Sources used by a scheme
but not stored locally remain identified in the specification map and module
source comments.

### Block ciphers and implementation circuits

Specifications, historical profiles and implementation papers. The SM4 file is cryptanalysis, not the normative GM/T specification. DES-era documents are retained for reproduction, not as a current deployment profile.

- [boyar-peralta-2011-a-depth-16-circuit-for-the-aes-s-box.pdf](pubs/boyar-peralta-2011-a-depth-16-circuit-for-the-aes-s-box.pdf)
- [camellia-specification.pdf](pubs/camellia-specification.pdf)
- [fips197.pdf](pubs/fips197.pdf)
- [fips46-3.pdf](pubs/fips46-3.pdf)
- [fips74.pdf](pubs/fips74.pdf)
- [nist-sp-800-67r2.pdf](pubs/nist-sp-800-67r2.pdf)
- [present-ches2007.pdf](pubs/present-ches2007.pdf)
- [rfc2144-cast128.pdf](pubs/rfc2144-cast128.pdf)
- [rfc3713-camellia.pdf](pubs/rfc3713-camellia.pdf)
- [rfc4009-seed-algorithm.pdf](pubs/rfc4009-seed-algorithm.pdf)
- [rfc4196-seed-ipsec.pdf](pubs/rfc4196-seed-ipsec.pdf)
- [rfc4269.txt](pubs/rfc4269.txt)
- [rfc4312-camellia-ssh.pdf](pubs/rfc4312-camellia-ssh.pdf)
- [rfc7801-kuznyechik.pdf](pubs/rfc7801-kuznyechik.pdf)
- [rfc8891-magma.pdf](pubs/rfc8891-magma.pdf)
- [serpent.pdf](pubs/serpent.pdf)
- [simon_speck_2013.pdf](pubs/simon_speck_2013.pdf)
- [sm4-linear-cryptanalysis-2024.pdf](pubs/sm4-linear-cryptanalysis-2024.pdf)
- [twofish-paper.pdf](pubs/twofish-paper.pdf)

### Stream ciphers and telecom test data

Algorithm definitions and companion test-data documents. RFC 8439 supersedes RFC 7539 for ChaCha20/Poly1305; the XChaCha file is the named draft. Telecom algorithm specifications and test data have separate roles.

- [chacha-20080128.pdf](pubs/chacha-20080128.pdf)
- [draft-irtf-cfrg-xchacha-03.pdf](pubs/draft-irtf-cfrg-xchacha-03.pdf)
- [eea3-eia3-sage-doc3-test-data-v1.1.pdf](pubs/eea3-eia3-sage-doc3-test-data-v1.1.pdf)
- [eea3-eia3-sage-doc3-test-data-v1.1.txt](pubs/eea3-eia3-sage-doc3-test-data-v1.1.txt)
- [rfc4503-rabbit.pdf](pubs/rfc4503-rabbit.pdf)
- [rfc7539-chacha20-poly1305.pdf](pubs/rfc7539-chacha20-poly1305.pdf)
- [rfc8439-chacha20-poly1305.pdf](pubs/rfc8439-chacha20-poly1305.pdf)
- [rfc8439.txt](pubs/rfc8439.txt)
- [salsafamily-20071225.pdf](pubs/salsafamily-20071225.pdf)
- [snow3g-sage-doc2-spec-v1.1.pdf](pubs/snow3g-sage-doc2-spec-v1.1.pdf)
- [ts-135216-snow3g.pdf](pubs/ts-135216-snow3g.pdf)
- [ts-135222-zuc.pdf](pubs/ts-135222-zuc.pdf)
- [uea2-uia2-sage-doc3-test-data-v1.1.doc](pubs/uea2-uia2-sage-doc3-test-data-v1.1.doc)
- [uea2-uia2-sage-doc3-test-data-v1.1.txt](pubs/uea2-uia2-sage-doc3-test-data-v1.1.txt)
- [zuc-sage-doc2-spec-v1.6.pdf](pubs/zuc-sage-doc2-spec-v1.6.pdf)

### Hashes, MACs and key derivation

Hash definitions, HMAC/HKDF constructions and published test vectors. PDF and text copies of the same RFC are both retained.

- [fips180-4.pdf](pubs/fips180-4.pdf)
- [fips198-1.pdf](pubs/fips198-1.pdf)
- [fips202.pdf](pubs/fips202.pdf)
- [rfc1321-md5.pdf](pubs/rfc1321-md5.pdf)
- [rfc1321.txt](pubs/rfc1321.txt)
- [rfc2104-hmac.pdf](pubs/rfc2104-hmac.pdf)
- [rfc4231-hmac-sha-test-vectors.pdf](pubs/rfc4231-hmac-sha-test-vectors.pdf)
- [rfc5869-hkdf.pdf](pubs/rfc5869-hkdf.pdf)
- [ripemd-160-a-strengthened-version-of-ripemd.pdf](pubs/ripemd-160-a-strengthened-version-of-ripemd.pdf)

### Block-cipher modes and authenticated encryption

Mode specifications, GCM submission material and RFC AEAD vectors. Cipher block size, tag length and nonce rules belong to each construction rather than the generic trait.

- [mcgrew-viega-2005-gcm-revised-spec.pdf](pubs/mcgrew-viega-2005-gcm-revised-spec.pdf)
- [rfc3394-aes-key-wrap.pdf](pubs/rfc3394-aes-key-wrap.pdf)
- [rfc3610-ccm.pdf](pubs/rfc3610-ccm.pdf)
- [rfc5297-siv.pdf](pubs/rfc5297-siv.pdf)
- [rfc7253-ocb.pdf](pubs/rfc7253-ocb.pdf)
- [rfc7253.txt](pubs/rfc7253.txt)
- [rfc8452-aes-gcm-siv.pdf](pubs/rfc8452-aes-gcm-siv.pdf)
- [rfc8452.txt](pubs/rfc8452.txt)
- [sp800-38a.pdf](pubs/sp800-38a.pdf)
- [sp800-38b.pdf](pubs/sp800-38b.pdf)
- [sp800-38c.pdf](pubs/sp800-38c.pdf)
- [sp800-38d.pdf](pubs/sp800-38d.pdf)
- [sp800-38d.txt](pubs/sp800-38d.txt)
- [sp800-38e.pdf](pubs/sp800-38e.pdf)
- [sp800-38f.pdf](pubs/sp800-38f.pdf)

### Random generation and entropy failures

SP 800-90A specifies deterministic mechanisms; the BADRANDOM thesis studies entropy failures. A DRBG specification does not supply or validate an entropy source.

- [hughes-2022-badrandom-the-effect-and-mitigations-for-low-entropy-random-numbers-in-tls.pdf](pubs/hughes-2022-badrandom-the-effect-and-mitigations-for-low-entropy-random-numbers-in-tls.pdf)
- [sp800-90a-r1.pdf](pubs/sp800-90a-r1.pdf)

### Multiprecision algorithms

Arithmetic references for the sibling rump implementation, which this crate uses with limb wiping enabled.

- [comba-1990-exponentiation-cryptosystems-on-the-ibm-pc.pdf](pubs/comba-1990-exponentiation-cryptosystems-on-the-ibm-pc.pdf)
- [karatsuba-ofman-1963-multiplication-of-multidigit-numbers-on-automata.pdf](pubs/karatsuba-ofman-1963-multiplication-of-multidigit-numbers-on-automata.pdf)

### Integer public-key schemes and finite-field standards

Original scheme papers and later signature/key-establishment standards. Primitive message spaces and protocol encodings are separate; retaining both FIPS 186 editions records the implemented historical profiles.

- [cocks-1973-note-on-non-secret-encryption.pdf](pubs/cocks-1973-note-on-non-secret-encryption.pdf)
- [elgamal-1985.pdf](pubs/elgamal-1985.pdf)
- [fips186-4.pdf](pubs/fips186-4.pdf)
- [fips186-5.pdf](pubs/fips186-5.pdf)
- [paillier-1999.pdf](pubs/paillier-1999.pdf)
- [rabin-1979-digitalized-signatures-and-public-key-functions.pdf](pubs/rabin-1979-digitalized-signatures-and-public-key-functions.pdf)
- [rfc8017-pkcs1-v2_2.pdf](pubs/rfc8017-pkcs1-v2_2.pdf)
- [rsa-1978.pdf](pubs/rsa-1978.pdf)
- [schmidt-samoa.pdf](pubs/schmidt-samoa.pdf)
- [sp800-56b-r2.pdf](pubs/sp800-56b-r2.pdf)

### Elliptic curves, agreement and deterministic signatures

Curve arithmetic and parameter documents, SEC 1 interoperability vectors, RFC 7748/8032 wire algorithms, RFC 6979 nonce derivation, and RFC 9180 hybrid public-key encryption. Editions are named in the filenames.

- [gec2-v0.3-test-vectors-for-sec1.pdf](pubs/gec2-v0.3-test-vectors-for-sec1.pdf)
- [rfc5903.txt](pubs/rfc5903.txt)
- [rfc6979-deterministic-dsa-ecdsa.pdf](pubs/rfc6979-deterministic-dsa-ecdsa.pdf)
- [rfc7748.txt](pubs/rfc7748.txt)
- [rfc8032-eddsa.pdf](pubs/rfc8032-eddsa.pdf)
- [rfc9180.txt](pubs/rfc9180.txt)
- [sec1-v1.0-elliptic-curve-cryptography.pdf](pubs/sec1-v1.0-elliptic-curve-cryptography.pdf)
- [sec1-v2-elliptic-curve-cryptography.pdf](pubs/sec1-v2-elliptic-curve-cryptography.pdf)
- [sec2-v1.0-recommended-elliptic-curve-domain-parameters.pdf](pubs/sec2-v1.0-recommended-elliptic-curve-domain-parameters.pdf)
- [sec2-v2-recommended-elliptic-curve-domain-parameters.pdf](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf)
- [sp800-56a-r3.pdf](pubs/sp800-56a-r3.pdf)

### Key containers and text encodings

Standard outer containers and PEM rules. These do not define the crate-specific key blobs or replace scheme-specific mathematical key checks.

- [rfc5208.txt](pubs/rfc5208.txt)
- [rfc5480.txt](pubs/rfc5480.txt)
- [rfc5915.txt](pubs/rfc5915.txt)
- [rfc5958.txt](pubs/rfc5958.txt)
- [rfc7468.txt](pubs/rfc7468.txt)

### Lattice KEMs, signatures and NTRU parameter sources

FIPS 203/204, NTRU round-3 and older NTRUEncrypt/EESS materials. The dense EES profile separates published fields, interoperability evidence and derived precomputation counts in src/public_key/ntru_ees_core.rs; these local papers are not a complete IEEE/ANSI parameter table.

- [eess1-v3.1.pdf](pubs/eess1-v3.1.pdf)
- [eess1v2.pdf](pubs/eess1v2.pdf)
- [fips203-ml-kem.pdf](pubs/fips203-ml-kem.pdf)
- [fips204-ml-dsa.pdf](pubs/fips204-ml-dsa.pdf)
- [hirschhorn-hoffstein-howgrave-graham-whyte-2009-choosing-ntruencrypt-parameters-in-light-of-combined-lattice-reduction-and-mitm-approaches.pdf](pubs/hirschhorn-hoffstein-howgrave-graham-whyte-2009-choosing-ntruencrypt-parameters-in-light-of-combined-lattice-reduction-and-mitm-approaches.pdf)
- [howgrave-graham-silverman-whyte-2005-choosing-parameter-sets-for-ntruencrypt-with-naep-and-sves-3.pdf](pubs/howgrave-graham-silverman-whyte-2005-choosing-parameter-sets-for-ntruencrypt-with-naep-and-sves-3.pdf)
- [ntru-round3-specification.pdf](pubs/ntru-round3-specification.pdf)
- [sp800-227-kem-properties.pdf](pubs/sp800-227-kem-properties.pdf)

### UOV and multivariate cryptanalysis

The round-3 specification defines the implemented key forms and encodings; the earlier construction and cryptanalysis papers explain the design context. They are not additional implemented variants.

- [beullens-2021-improved-cryptanalysis-of-uov-and-rainbow.pdf](pubs/beullens-2021-improved-cryptanalysis-of-uov-and-rainbow.pdf)
- [kipnis-patarin-goubin-1999-unbalanced-oil-and-vinegar-signature-schemes.pdf](pubs/kipnis-patarin-goubin-1999-unbalanced-oil-and-vinegar-signature-schemes.pdf)
- [kipnis-shamir-1998-cryptanalysis-of-the-oil-and-vinegar-signature-scheme.pdf](pubs/kipnis-shamir-1998-cryptanalysis-of-the-oil-and-vinegar-signature-scheme.pdf)
- [uov-round3-specification.pdf](pubs/uov-round3-specification.pdf)

### HQC

Version 5.1 is the implemented HQC specification. Published KAT, Reed–Solomon and independent rejection fixtures are indexed separately in SPECIFICATIONS.md.

- [hqc-specification-v5.1.pdf](pubs/hqc-specification-v5.1.pdf)

## BibTeX

```bibtex
@misc{simon-speck-2013,
  author       = {Ray Beaulieu and Douglas Shors and Jason Smith and
                  Stefan Treatman-Clark and Bryan Weeks and Louis Wingers},
  title        = {The {SIMON} and {SPECK} Families of Lightweight Block Ciphers},
  howpublished = {{IACR} Cryptology ePrint Archive, Report 2013/404},
  year         = {2013},
  url          = {https://eprint.iacr.org/2013/404},
}

@techreport{fips197,
  author      = {{National Institute of Standards and Technology}},
  title       = {Advanced Encryption Standard ({AES})},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 197},
  year        = {2001},
  month       = nov,
  url         = {https://csrc.nist.gov/publications/detail/fips/197/final},
}

@techreport{fips202,
  author      = {{National Institute of Standards and Technology}},
  title       = {{SHA}-3 Standard: Permutation-Based Hash and Extendable-Output Functions},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 202},
  year        = {2015},
  month       = aug,
  url         = {https://csrc.nist.gov/pubs/fips/202/final},
}

@techreport{fips180-4,
  author      = {{National Institute of Standards and Technology}},
  title       = {Secure Hash Standard ({SHS})},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 180-4},
  year        = {2015},
  month       = aug,
  url         = {https://csrc.nist.gov/pubs/fips/180-4/upd1/final},
}

@techreport{rfc1321,
  author      = {R. Rivest},
  title       = {The {MD5} Message-Digest Algorithm},
  type        = {{RFC}},
  number      = {1321},
  institution = {IETF},
  year        = {1992},
  month       = apr,
  doi         = {10.17487/RFC1321},
  url         = {https://www.rfc-editor.org/rfc/rfc1321},
  note        = {Local copy: pubs/rfc1321-md5.pdf},
}

@inproceedings{dobbertin-bosselaers-preneel-1996-ripemd160,
  author    = {Hans Dobbertin and Antoon Bosselaers and Bart Preneel},
  title     = {{RIPEMD}-160: A Strengthened Version of {RIPEMD}},
  booktitle = {Fast Software Encryption},
  series    = {Lecture Notes in Computer Science},
  volume    = {1039},
  pages     = {71--82},
  year      = {1996},
  publisher = {Springer},
  doi       = {10.1007/3-540-60865-6_46},
  url       = {https://link.springer.com/chapter/10.1007/3-540-60865-6_46},
  note      = {Local copy: pubs/ripemd-160-a-strengthened-version-of-ripemd.pdf},
}

@techreport{fips198-1,
  author      = {{National Institute of Standards and Technology}},
  title       = {The Keyed-Hash Message Authentication Code ({HMAC})},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 198-1},
  year        = {2008},
  month       = jul,
  url         = {https://csrc.nist.gov/pubs/fips/198-1/final},
}

@techreport{fips186-5,
  author      = {{National Institute of Standards and Technology}},
  title       = {Digital Signature Standard ({DSS})},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 186-5},
  year        = {2023},
  month       = feb,
  url         = {https://csrc.nist.gov/pubs/fips/186-5/final},
}

@misc{sp800-90a-r1,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Random Number Generation Using Deterministic Random Bit Generators},
  howpublished = {Special Publication 800-90A Revision 1},
  year         = {2015},
  month        = jun,
  url          = {https://csrc.nist.gov/pubs/sp/800/90/a/r1/final},
}

@phdthesis{hughes-2022-badrandom,
  author = {James P. Hughes},
  title  = {{BADRANDOM: The Effect and Mitigations for Low Entropy Random Numbers in TLS}},
  school = {University of California, Santa Cruz},
  year   = {2022},
  month  = feb,
  note   = {Local copy: pubs/hughes-2022-badrandom-the-effect-and-mitigations-for-low-entropy-random-numbers-in-tls.pdf},
}

@misc{sp800-56b-r2,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Pair-Wise Key-Establishment Using Integer Factorization Cryptography},
  howpublished = {Special Publication 800-56B Revision 2},
  year         = {2019},
  month        = mar,
  url          = {https://csrc.nist.gov/pubs/sp/800/56/b/r2/final},
}

@article{cocks-1973,
  author  = {Clifford Cocks},
  title   = {A Note on Non-Secret Encryption},
  journal = {{CESG} Research Memorandum},
  year    = {1973},
}

@article{rsa-1978,
  author  = {Ronald L. Rivest and Adi Shamir and Leonard Adleman},
  title   = {A Method for Obtaining Digital Signatures and Public-Key Cryptosystems},
  journal = {Communications of the ACM},
  volume  = {21},
  number  = {2},
  pages   = {120--126},
  year    = {1978},
  doi     = {10.1145/359340.359342},
}

@misc{rfc8017,
  author       = {K. Moriarty and B. Kaliski and J. Jonsson and A. Rusch},
  title        = {{PKCS} \#1: RSA Cryptography Specifications Version 2.2},
  howpublished = {RFC 8017},
  year         = {2016},
  month        = nov,
  doi          = {10.17487/RFC8017},
  url          = {https://www.rfc-editor.org/rfc/rfc8017},
}

@article{elgamal-1985,
  author  = {Taher ElGamal},
  title   = {A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms},
  journal = {{IEEE} Transactions on Information Theory},
  volume  = {31},
  number  = {4},
  pages   = {469--472},
  year    = {1985},
  doi     = {10.1109/TIT.1985.1057074},
}

@article{rabin-1979,
  author  = {Michael O. Rabin},
  title   = {Digitalized Signatures and Public-Key Functions as Intractable as Factorization},
  journal = {MIT Laboratory for Computer Science Technical Report},
  number  = {MIT/LCS/TR-212},
  year    = {1979},
}

@inproceedings{paillier-1999,
  author    = {Pascal Paillier},
  title     = {Public-Key Cryptosystems Based on Composite Degree Residuosity Classes},
  booktitle = {Advances in Cryptology --- EUROCRYPT '99},
  series    = {Lecture Notes in Computer Science},
  volume    = {1592},
  pages     = {223--238},
  year      = {1999},
  publisher = {Springer},
  doi       = {10.1007/3-540-48910-X_16},
}

@inproceedings{schmidt-samoa-2005,
  author    = {Katja Schmidt-Samoa},
  title     = {A New Rabin-Type Trapdoor Permutation Equivalent to Factoring},
  booktitle = {Electronic Notes in Theoretical Computer Science},
  volume    = {157},
  pages     = {79--94},
  year      = {2006},
  publisher = {Elsevier},
  doi       = {10.1016/j.entcs.2005.11.052},
}

@article{comba-1990,
  author  = {Paul G. Comba},
  title   = {Exponentiation Cryptosystems on the {IBM} {PC}},
  journal = {{IBM} Systems Journal},
  volume  = {29},
  number  = {4},
  pages   = {526--538},
  year    = {1990},
}

@article{karatsuba-ofman-1963,
  author  = {Anatolii A. Karatsuba and Yuri Ofman},
  title   = {Multiplication of Multidigit Numbers on Automata},
  journal = {Soviet Physics Doklady},
  volume  = {7},
  pages   = {595--596},
  year    = {1963},
  note    = {English translation of Doklady Akademii Nauk SSSR 145(2):293--294 (1962)},
}

@misc{sp800-38a,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: Methods and Techniques},
  howpublished = {Special Publication 800-38A},
  year         = {2001},
  month        = dec,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/a/final},
}

@misc{sp800-38b,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: The {CMAC} Mode for Authentication},
  howpublished = {Special Publication 800-38B},
  year         = {2005},
  month        = may,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/b/final},
}

@misc{sp800-38c,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: The {CCM} Mode for Authentication and Confidentiality},
  howpublished = {Special Publication 800-38C},
  year         = {2004},
  month        = may,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/c/final},
  note         = {Local copy: pubs/sp800-38c.pdf},
}

@misc{sp800-38d,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode ({GCM}) and {GMAC}},
  howpublished = {Special Publication 800-38D},
  year         = {2007},
  month        = nov,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/d/final},
}

@misc{sp800-38e,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: The {XTS}-{AES} Mode for Confidentiality on Storage Devices},
  howpublished = {Special Publication 800-38E},
  year         = {2010},
  month        = jan,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/e/final},
}

@misc{sp800-38f,
  author       = {{National Institute of Standards and Technology}},
  title        = {Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping},
  howpublished = {Special Publication 800-38F},
  year         = {2012},
  month        = dec,
  url          = {https://csrc.nist.gov/pubs/sp/800/38/f/final},
}

@techreport{rfc3394,
  author      = {J. Schaad and R. Housley},
  title       = {Advanced Encryption Standard ({AES}) Key Wrap Algorithm},
  type        = {{RFC}},
  number      = {3394},
  institution = {IETF},
  year        = {2002},
  month       = sep,
  doi         = {10.17487/RFC3394},
  url         = {https://www.rfc-editor.org/rfc/rfc3394},
  note        = {Local copy: pubs/rfc3394-aes-key-wrap.pdf},
}

@techreport{rfc5297,
  author      = {P. Rogaway and T. Shrimpton},
  title       = {Synthetic Initialization Vector ({SIV}) Authenticated Encryption Using the Advanced Encryption Standard ({AES})},
  type        = {{RFC}},
  number      = {5297},
  institution = {IETF},
  year        = {2008},
  month       = oct,
  doi         = {10.17487/RFC5297},
  url         = {https://www.rfc-editor.org/rfc/rfc5297},
  note        = {Local copy: pubs/rfc5297-siv.pdf},
}

@techreport{rfc7253,
  author      = {T. Krovetz and P. Rogaway},
  title       = {The {OCB} Authenticated-Encryption Algorithm},
  type        = {{RFC}},
  number      = {7253},
  institution = {IETF},
  year        = {2014},
  month       = may,
  doi         = {10.17487/RFC7253},
  url         = {https://www.rfc-editor.org/rfc/rfc7253},
  note        = {Local copy: pubs/rfc7253-ocb.pdf},
}

@techreport{rfc8452,
  author      = {S. Gueron and A. Langley and Y. Lindell},
  title       = {{AES}-{GCM}-{SIV}: Nonce Misuse-Resistant Authenticated Encryption},
  type        = {{RFC}},
  number      = {8452},
  institution = {IETF},
  year        = {2019},
  month       = apr,
  url         = {https://www.rfc-editor.org/rfc/rfc8452},
}

@misc{boyar-peralta-2011,
  author       = {Joan Boyar and Ren{\'e} Peralta},
  title        = {A depth-16 circuit for the {AES} {S}-box},
  howpublished = {{IACR} Cryptology ePrint Archive, Report 2011/332},
  year         = {2011},
  url          = {https://eprint.iacr.org/2011/332},
}

@techreport{fips46-3,
  author      = {{National Institute of Standards and Technology}},
  title       = {Data Encryption Standard ({DES})},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 46-3},
  year        = {1999},
  month       = oct,
  url         = {https://csrc.nist.gov/publications/detail/fips/46/3/archive/1999-10-25},
}

@techreport{rfc2144,
  author      = {C. Adams},
  title       = {The CAST-128 Encryption Algorithm},
  type        = {{RFC}},
  number      = {2144},
  institution = {IETF},
  year        = {1997},
  month       = may,
  url         = {https://www.rfc-editor.org/rfc/rfc2144},
}

@inproceedings{anderson-biham-knudsen-1998-serpent,
  author    = {Ross Anderson and Eli Biham and Lars Knudsen},
  title     = {Serpent: A Proposal for the Advanced Encryption Standard},
  booktitle = {Fast Software Encryption --- FSE 1998},
  editor    = {Alfred J. Menezes},
  series    = {Lecture Notes in Computer Science},
  volume    = {1372},
  pages     = {222--238},
  publisher = {Springer},
  year      = {1998},
  doi       = {10.1007/3-540-69710-1_15},
  url       = {https://www.cl.cam.ac.uk/archive/rja14/Papers/serpent.pdf},
}

@misc{twofish-1998,
  author       = {Bruce Schneier and John Kelsey and Doug Whiting and
                  David Wagner and Chris Hall and Niels Ferguson},
  title        = {Twofish: A 128-Bit Block Cipher},
  howpublished = {AES submission / design paper},
  year         = {1998},
  url          = {https://www.schneier.com/wp-content/uploads/2016/02/paper-twofish-paper.pdf},
}

@misc{camellia-spec,
  author       = {Kazumaro Aoki and Takeshi Ichikawa and Masayuki Kanda and
                  Mitsuru Matsui and Shiho Moriai and Junko Nakajima and
                  Toshio Tokita},
  title        = {Specification of Camellia, a 128-bit Block Cipher},
  howpublished = {CRYPTREC submission / algorithm specification},
  year         = {2001},
  url          = {https://www.cryptrec.go.jp/en/cryptrec_03_spec_cypherlist_files/PDF/06_01espec.pdf},
}

@techreport{rfc3713,
  author      = {Mitsuru Matsui and Junko Nakajima and Shiho Moriai},
  title       = {A Description of the Camellia Encryption Algorithm},
  type        = {{RFC}},
  number      = {3713},
  institution = {IETF},
  year        = {2004},
  month       = apr,
  url         = {https://www.rfc-editor.org/rfc/rfc3713},
}

@techreport{rfc4312,
  author      = {K. Seo and S. Kent},
  title       = {Camellia Encryption Algorithm Use with IPsec},
  type        = {{RFC}},
  number      = {4312},
  institution = {IETF},
  year        = {2005},
  month       = dec,
  url         = {https://www.rfc-editor.org/rfc/rfc4312},
}

@techreport{rfc4009,
  author      = {Jongwook Park and Sungjae Lee and Jeeyeon Kim and Jaeil Lee},
  title       = {The {SEED} Encryption Algorithm},
  type        = {{RFC}},
  number      = {4009},
  institution = {IETF},
  year        = {2005},
  month       = feb,
  url         = {https://www.rfc-editor.org/rfc/rfc4009},
}

@techreport{rfc4196,
  author      = {Hyangjin Lee and Jaeho Yoon and Seoklae Lee and Jaeil Lee},
  title       = {The {SEED} Cipher Algorithm and Its Use with {IPsec}},
  type        = {{RFC}},
  number      = {4196},
  institution = {IETF},
  year        = {2005},
  month       = oct,
  url         = {https://www.rfc-editor.org/rfc/rfc4196},
}

@techreport{sp800-67r2,
  author      = {{National Institute of Standards and Technology}},
  title       = {Recommendation for the Triple Data Encryption Algorithm
                 ({TDEA}) Block Cipher},
  institution = {National Institute of Standards and Technology},
  type        = {{NIST Special Publication}},
  number      = {800-67 Revision 2},
  year        = {2017},
  month       = nov,
  url         = {https://csrc.nist.gov/publications/detail/sp/800-67/rev-2/final},
}

@book{daemen-rijmen-2002,
  author    = {Joan Daemen and Vincent Rijmen},
  title     = {The Design of {Rijndael}: {AES} --- The Advanced Encryption Standard},
  publisher = {Springer},
  year      = {2002},
  isbn      = {978-3-540-42580-9},
}

@techreport{rfc7801,
  author      = {V. Dolmatov},
  title       = {GOST R 34.12-2015: Block Cipher ``Grasshopper''},
  type        = {{RFC}},
  number      = {7801},
  institution = {IETF},
  year        = {2016},
  month       = mar,
  url         = {https://www.rfc-editor.org/rfc/rfc7801},
}

@techreport{rfc8891,
  author      = {V. Dolmatov and A. Degtyarev},
  title       = {GOST R 34.12-2015: Block Cipher ``Magma''},
  type        = {{RFC}},
  number      = {8891},
  institution = {IETF},
  year        = {2020},
  month       = sep,
  url         = {https://www.rfc-editor.org/rfc/rfc8891},
}

@inproceedings{bogdanov-2007-present,
  author    = {Andrey Bogdanov and Lars R. Knudsen and Gregor Leander and
               Christof Paar and Axel Poschmann and Matthew J. B. Robshaw and
               Yannick Seurin and Charlotte Vikkelsoe},
  title     = {{PRESENT}: An Ultra-Lightweight Block Cipher},
  booktitle = {Cryptographic Hardware and Embedded Systems --- {CHES} 2007},
  year      = {2007},
  pages     = {450--466},
  publisher = {Springer},
  url       = {https://crypto.orange-labs.fr/papers/ches2007-450.pdf},
}

@techreport{gm-t-0002-2012,
  author      = {{State Cryptography Administration of the People's Republic of China}},
  title       = {{SM4} Block Cipher Algorithm},
  institution = {{State Cryptography Administration of the People's Republic of China}},
  type        = {{GM/T}},
  number      = {0002-2012},
  year        = {2012},
  month       = mar,
  url         = {https://www.gmbz.org.cn/upload/2025-01-23/1737625646289030731.pdf},
  note        = {English translation of the Chinese standard},
}

@article{liu-2024-sm4-linear,
  author  = {Qi Liu and others},
  title   = {Linear Cryptanalysis of {SM4} based on Correlation of Binary Masks},
  journal = {Highlights in Science, Engineering and Technology},
  volume  = {83},
  pages   = {17--22},
  year    = {2024},
  url     = {https://zenodo.org/records/10867006/files/_3_219_17-22_Liu.pdf?download=1},
}

@techreport{etsi-sage-zuc-v16,
  author      = {{ETSI SAGE}},
  title       = {Specification of the 3GPP Confidentiality and Integrity Algorithms
                 128-{EEA3} \& 128-{EIA3}; Document 2: {ZUC} Specification},
  institution = {{European Telecommunications Standards Institute}},
  type        = {Specification},
  version     = {1.6},
  year        = {2011},
  note        = {Referenced by 3GPP TS 35.222 / ETSI TS 135 222},
  url         = {https://www.etsi.org/deliver/etsi_ts/135200_135299/135222/16.00.00_60/ts_135222v160000p.pdf},
}

@incollection{salsafamily-2007,
  author    = {Daniel J. Bernstein},
  title     = {The {Salsa20} family of stream ciphers},
  booktitle = {New Stream Cipher Designs},
  series    = {Lecture Notes in Computer Science},
  volume    = {4986},
  pages     = {84--97},
  publisher = {Springer},
  year      = {2008},
  note      = {Author's specification PDF dated 2007-12-25},
  url       = {https://cr.yp.to/snuffle/salsafamily-20071225.pdf},
}

@techreport{rfc4503,
  author      = {M. Boesgaard and M. Vesterager and T. Pedersen and J. Christiansen},
  title       = {The {Rabbit} Cipher Algorithm},
  type        = {{RFC}},
  number      = {4503},
  institution = {IETF},
  year        = {2006},
  month       = may,
  url         = {https://www.rfc-editor.org/rfc/rfc4503},
}

@misc{chacha-2008,
  author       = {Daniel J. Bernstein},
  title        = {ChaCha, a variant of Salsa20},
  howpublished = {Author's specification paper},
  year         = {2008},
  month        = jan,
  url          = {https://cr.yp.to/chacha/chacha-20080128.pdf},
}

@techreport{rfc8439,
  author      = {Y. Nir and A. Langley},
  title       = {ChaCha20 and Poly1305 for {IETF} Protocols},
  type        = {{RFC}},
  number      = {8439},
  institution = {IETF},
  year        = {2018},
  month       = jun,
  url         = {https://www.rfc-editor.org/rfc/rfc8439},
}

@misc{draft-irtf-cfrg-xchacha-03,
  author       = {A. Langley and Y. Nir},
  title        = {{XChaCha}: eXtended-nonce ChaCha and {AEAD}\_XChaCha20\_Poly1305},
  howpublished = {Internet-Draft, draft-irtf-cfrg-xchacha-03},
  year         = {2020},
  month        = jan,
  url          = {https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt},
  note         = {Local PDF copy in `pubs/` generated from the IETF draft text},
}

@inproceedings{ajtai-1996,
  author    = {Mikl{\'o}s Ajtai},
  title     = {Generating Hard Instances of Lattice Problems (Extended Abstract)},
  booktitle = {Proceedings of the Twenty-Eighth Annual ACM Symposium on Theory of Computing},
  series    = {STOC '96},
  pages     = {99--108},
  year      = {1996},
  publisher = {Association for Computing Machinery},
  doi       = {10.1145/237814.237838},
}

@inproceedings{ajtai-dwork-1997,
  author    = {Mikl{\'o}s Ajtai and Cynthia Dwork},
  title     = {A Public-Key Cryptosystem with Worst-Case/Average-Case Equivalence},
  booktitle = {Proceedings of the Twenty-Ninth Annual ACM Symposium on Theory of Computing},
  series    = {STOC '97},
  pages     = {284--293},
  year      = {1997},
  publisher = {Association for Computing Machinery},
  doi       = {10.1145/258533.258604},
}

@techreport{fips203,
  author      = {{National Institute of Standards and Technology}},
  title       = {Module-Lattice-Based Key-Encapsulation Mechanism Standard},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 203},
  year        = {2024},
  month       = aug,
  doi         = {10.6028/NIST.FIPS.203},
  url         = {https://csrc.nist.gov/pubs/fips/203/final},
}

@techreport{fips204,
  author      = {{National Institute of Standards and Technology}},
  title       = {Module-Lattice-Based Digital Signature Standard},
  institution = {National Institute of Standards and Technology},
  type        = {{Federal Information Processing Standard}},
  number      = {FIPS PUB 204},
  year        = {2024},
  month       = aug,
  doi         = {10.6028/NIST.FIPS.204},
  url         = {https://csrc.nist.gov/pubs/fips/204/final},
}

@misc{hqc-v5.1,
  author       = {Philippe Gaborit and Carlos Aguilar-Melchor and Nicolas Aragon and
                  Slim Bettaieb and Lo{\"\i}c Bidoux and Olivier Blazy and
                  Jean-Christophe Deneuville and Edoardo Persichetti and Gilles Z{\'e}mor and
                  Jurjen Bos and Arnaud Dion and J{\'e}r{\^o}me Lacan and Jean-Marc Robert and
                  Pascal V{\'e}ron and Paulo L. Barreto and Santosh Ghosh and Shay Gueron and
                  Tim G{\"u}neysu and Rafael Misoczki and Jan Richter-Brockmann and
                  Nicolas Sendrier and Jean-Pierre Tillich and Valentin Vasseur},
  title        = {Hamming Quasi-Cyclic ({HQC}), Version 5.1},
  year         = {2026},
  month        = nov,
  url          = {https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf},
  note         = {Local copy: pubs/hqc-specification-v5.1.pdf},
}

@misc{uov-round3,
  author       = {Ward Beullens and Ming-Shing Chen and Jintai Ding and Boru Gong and
                  Matthias J. Kannwischer and Jacques Patarin and Bo-Yuan Peng and
                  Dieter Schmidt and Cheng-Jhih Shih and Chengdong Tao and Bo-Yin Yang},
  title        = {{UOV}: Unbalanced Oil and Vinegar. Algorithm Specifications and
                  Supporting Documentation, Version 3.0},
  howpublished = {NIST Post-Quantum Cryptography: Additional Digital Signature Schemes, Round 3},
  year         = {2026},
  month        = aug,
  url          = {https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip},
  note         = {Local copy: pubs/uov-round3-specification.pdf},
}

@inproceedings{kipnis-patarin-goubin-1999,
  author    = {Aviad Kipnis and Jacques Patarin and Louis Goubin},
  title     = {Unbalanced Oil and Vinegar Signature Schemes},
  booktitle = {Advances in Cryptology -- {EUROCRYPT} '99},
  series    = {Lecture Notes in Computer Science},
  volume    = {1592},
  pages     = {206--222},
  publisher = {Springer},
  year      = {1999},
  doi       = {10.1007/3-540-48910-X_15},
  note      = {Local copy: pubs/kipnis-patarin-goubin-1999-unbalanced-oil-and-vinegar-signature-schemes.pdf},
}

@inproceedings{kipnis-shamir-1998,
  author    = {Aviad Kipnis and Adi Shamir},
  title     = {Cryptanalysis of the Oil and Vinegar Signature Scheme},
  booktitle = {Advances in Cryptology -- {CRYPTO} '98},
  series    = {Lecture Notes in Computer Science},
  volume    = {1462},
  pages     = {257--266},
  publisher = {Springer},
  year      = {1998},
  doi       = {10.1007/BFb0055733},
  note      = {Local copy: pubs/kipnis-shamir-1998-cryptanalysis-of-the-oil-and-vinegar-signature-scheme.pdf},
}

@inproceedings{beullens-2021,
  author    = {Ward Beullens},
  title     = {Improved Cryptanalysis of {UOV} and {Rainbow}},
  booktitle = {Advances in Cryptology -- {EUROCRYPT} 2021},
  series    = {Lecture Notes in Computer Science},
  volume    = {12696},
  pages     = {348--373},
  publisher = {Springer},
  year      = {2021},
  doi       = {10.1007/978-3-030-77870-5_13},
  note      = {Local copy: pubs/beullens-2021-improved-cryptanalysis-of-uov-and-rainbow.pdf},
}
```
