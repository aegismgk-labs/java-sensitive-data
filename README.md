# java-sensitive-data

A small Java library from AegisMGK Technologies that finds payment card, US Social Security
and US bank routing numbers typed into free text, so an application can warn before saving.
No runtime dependencies. Java 17 or later.

**This is a proof of concept.** Our shipped apps are Apple-native. This code is here to compare
the Java and Swift approaches and to hold ideas for future development. It is not used in a
shipped application, and it is not on Maven Central.

It is the Java port of the number guard in
[swift-sensitive-data](https://github.com/aegismgk-labs/swift-sensitive-data). That package's
CloudKit field-encryption helper is not ported, because CloudKit does its encryption.

Read the [threat model](THREAT_MODEL.md) first. This is not a security boundary, and the
library contains no cryptography.

## Use

```java
import com.aegismgk.sensitivedata.SensitiveNumber;

var findings = SensitiveNumber.newFindings(notes, savedNotes);
if (!findings.isEmpty()) {
    // Ask the user: keep it, or remove it?
}
String cleaned = SensitiveNumber.removingNewFindings(notes, savedNotes);
```

A finding holds a kind and a position, never the number. Pass `null` as the saved text for a
new record. `removingNewFindings` throws `IllegalArgumentException` for text built to nest
numbers many levels deep, instead of returning it partly cleaned.

## Install

Clone the repository and run `mvn install`, then add:

```xml
<dependency>
  <groupId>com.aegismgk</groupId>
  <artifactId>sensitive-data</artifactId>
  <version>0.1.0</version>
</dependency>
```

Run the tests with `mvn test`.

## License

[MIT](LICENSE).
