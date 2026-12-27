package com.aegismgk.sensitivedata;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Finds numbers an application has no reason to store (payment cards, US Social Security
 * numbers, US bank routing numbers) in free text, so it can warn before the text is saved.
 *
 * <p>A proof of concept ported from Swift for comparison and future ideas. It is not used in a
 * shipped application.
 *
 * <p>This helps a user avoid a mistake. It is not a security boundary: see THREAT_MODEL.md.
 */
public final class SensitiveNumber {

    /** What a number looks like. */
    public enum Kind {
        PAYMENT_CARD,
        SOCIAL_SECURITY,
        BANK_ROUTING
    }

    /**
     * Carries the location only. The matched digits are not copied into the result, so
     * logging a finding does not log the number.
     *
     * @param kind what the number looks like
     * @param start index of its first {@code char} in the scanned string
     * @param end index after its last {@code char}
     */
    public record Finding(Kind kind, int start, int end) {
    }

    /** A block of digits with no separator in it. */
    private record Group(int start, int end) {
        int digits() {
            return end - start;
        }
    }

    /** The longest number any detector accepts. Bounds the work done on long digit runs. */
    private static final int MAX_DIGITS = 19;

    /**
     * Removing a number can join its neighbors into a new one. Ordinary text settles in a pass
     * or two. Text built to nest numbers would otherwise take time growing with its square.
     */
    private static final int MAX_REMOVAL_PASSES = 16;

    private static final Pattern SSN_FORMAT = Pattern.compile("[0-9]{3}-[0-9]{2}-[0-9]{4}");
    private static final Pattern SSN_CONTEXT =
            context("\\bssn\\b|social\\s*security|\\bsoc\\.?\\s*sec\\b|\\bss\\s*#");
    private static final Pattern ROUTING_CONTEXT =
            context("\\brouting\\b|\\baba\\b|\\brtn\\b|\\baccount\\b|\\bacct\\b");
    private static final Pattern REPEATED_BLANKS = Pattern.compile("[ \t]{2,}");

    private SensitiveNumber() {
    }

    /** Case-insensitive, with Unicode word boundaries and whitespace. */
    private static Pattern context(String regex) {
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CHARACTER_CLASS);
    }

    // Scanning

    /**
     * Every number found in {@code text}, left to right.
     *
     * @param text the text to scan
     * @return the findings, empty if there are none
     */
    public static List<Finding> scan(String text) {
        Objects.requireNonNull(text, "text");
        boolean ssnContext = SSN_CONTEXT.matcher(text).find();
        boolean routingContext = ROUTING_CONTEXT.matcher(text).find();

        List<Finding> findings = new ArrayList<>();
        int index = 0;
        while (index < text.length()) {
            if (!isDigit(text.charAt(index))) {
                index++;
                continue;
            }
            // A run is digit groups joined by a single space or hyphen. It is read by hand:
            // a regular expression with a repeated group can overflow the stack on a long run.
            List<Group> run = new ArrayList<>();
            int groupStart = index;
            while (true) {
                while (index < text.length() && isDigit(text.charAt(index))) {
                    index++;
                }
                run.add(new Group(groupStart, index));
                if (index + 1 < text.length() && isSeparator(text.charAt(index))
                        && isDigit(text.charAt(index + 1))) {
                    groupStart = ++index;
                } else {
                    break;
                }
            }
            scanRun(text, run, ssnContext, routingContext, findings);
        }
        return findings;
    }

    /**
     * A run can join neighbors ("4111 1111 1111 1111 123-45-6789"), so this tests windows of
     * its digit groups, longest first, left to right.
     */
    private static void scanRun(String text, List<Group> groups, boolean ssnContext,
                                boolean routingContext, List<Finding> findings) {
        int start = 0;
        while (start < groups.size()) {
            int last = start;
            int count = 0;
            while (last < groups.size() && count + groups.get(last).digits() <= MAX_DIGITS) {
                count += groups.get(last).digits();
                last++;
            }
            int next = start + 1;
            for (int end = last - 1; end >= start; end--) {
                int from = groups.get(start).start();
                int to = groups.get(end).end();
                Kind kind = classify(text.substring(from, to), ssnContext, routingContext);
                if (kind != null) {
                    findings.add(new Finding(kind, from, to));
                    next = end + 1;
                    break;
                }
            }
            start = next;
        }
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isSeparator(char c) {
        return c == ' ' || c == '-';
    }

    private static String digitsOnly(String run) {
        return run.replace(" ", "").replace("-", "");
    }

    private static Kind classify(String run, boolean ssnContext, boolean routingContext) {
        String digits = digitsOnly(run);
        if (digits.chars().allMatch(c -> c == '0')) {
            return null;
        }
        if (digits.length() >= 13 && digits.length() <= MAX_DIGITS) {
            // The major consumer card networks start with 2 through 6.
            char first = digits.charAt(0);
            return first >= '2' && first <= '6' && passesLuhn(digits) ? Kind.PAYMENT_CARD : null;
        }
        if (digits.length() == 9) {
            boolean formatted = SSN_FORMAT.matcher(run).matches();
            boolean bareWithContext = run.equals(digits) && ssnContext;
            if ((formatted || bareWithContext) && isIssuableSsn(digits)) {
                return Kind.SOCIAL_SECURITY;
            }
            if (routingContext && passesAbaChecksum(digits)) {
                return Kind.BANK_ROUTING;
            }
        }
        return null;
    }

    // Validators. Each expects ASCII digits only.

    static boolean passesLuhn(String digits) {
        int sum = 0;
        for (int offset = 0; offset < digits.length(); offset++) {
            int value = digits.charAt(digits.length() - 1 - offset) - '0';
            if (offset % 2 == 1) {
                value *= 2;
                if (value > 9) {
                    value -= 9;
                }
            }
            sum += value;
        }
        return !digits.isEmpty() && sum % 10 == 0;
    }

    /** Area 000, 666 and 900-999, group 00, and serial 0000 are never issued. */
    static boolean isIssuableSsn(String digits) {
        if (digits.length() != 9) {
            return false;
        }
        int area = Integer.parseInt(digits, 0, 3, 10);
        int group = Integer.parseInt(digits, 3, 5, 10);
        int serial = Integer.parseInt(digits, 5, 9, 10);
        return area != 0 && area != 666 && area < 900 && group != 0 && serial != 0;
    }

    /** ABA weights 3, 7, 1 repeating. The weighted sum is a multiple of 10. */
    static boolean passesAbaChecksum(String digits) {
        if (digits.length() != 9) {
            return false;
        }
        int[] weights = {3, 7, 1};
        int sum = 0;
        for (int i = 0; i < digits.length(); i++) {
            sum += (digits.charAt(i) - '0') * weights[i % 3];
        }
        return sum % 10 == 0;
    }

    // Editor support

    /**
     * Findings in {@code text} whose number was not already in {@code original}, so a value
     * the user chose to keep is not flagged again on every later save.
     *
     * @param text the edited text
     * @param original the text as last saved, or {@code null} if there is none
     * @return the new findings, with positions in {@code text}
     */
    public static List<Finding> newFindings(String text, String original) {
        String old = original == null ? "" : original;
        Set<String> kept = scan(old).stream()
                .map(finding -> numberAt(old, finding))
                .collect(Collectors.toSet());
        return scan(text).stream()
                .filter(finding -> !kept.contains(numberAt(text, finding)))
                .toList();
    }

    /** Like {@link String#strip()}, but also removes no-break spaces, which pasted text often has. */
    private static String trim(String text) {
        int start = 0;
        int end = text.length();
        while (start < end && isBlank(text.charAt(start))) {
            start++;
        }
        while (end > start && isBlank(text.charAt(end - 1))) {
            end--;
        }
        return text.substring(start, end);
    }

    private static boolean isBlank(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '\u0085';
    }

    private static String numberAt(String text, Finding finding) {
        return digitsOnly(text.substring(finding.start(), finding.end()));
    }

    /**
     * {@code text} with every newly detected number removed and leftover spacing tidied.
     *
     * @param text the edited text
     * @param original the text as last saved, or {@code null} if there is none
     * @return the cleaned text, or {@code text} unchanged if nothing new was found
     * @throws IllegalArgumentException if numbers are still being found after
     *     {@value #MAX_REMOVAL_PASSES} passes; no partly cleaned text is returned
     */
    public static String removingNewFindings(String text, String original) {
        String result = text;
        // Repeat, because removing one number can join its neighbors into another.
        for (int pass = 0; pass <= MAX_REMOVAL_PASSES; pass++) {
            List<Finding> findings = newFindings(result, original);
            if (findings.isEmpty()) {
                return result;
            }
            StringBuilder edited = new StringBuilder(result);
            for (int i = findings.size() - 1; i >= 0; i--) {
                edited.delete(findings.get(i).start(), findings.get(i).end());
            }
            result = trim(REPEATED_BLANKS.matcher(edited).replaceAll(" "));
        }
        // The message carries none of the text.
        throw new IllegalArgumentException("Numbers are nested too deeply to remove");
    }
}
