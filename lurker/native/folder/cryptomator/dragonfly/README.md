# DragonFly Cryptomator integration
The private runtime uses upstream jFUSE 0.7.3, bindings generated with jextract, and stock libfuse2. The Java engine runs as the login user. The authorized native adapter handles mount and normal unmount. Keep the upstream CryptoFS, cryptolib and SIV JARs intact. See the [DragonFly case profile](../../../../../DIRECTIVES/TEST_SUITES/platforms/DRAGONFLYBSD.md).
