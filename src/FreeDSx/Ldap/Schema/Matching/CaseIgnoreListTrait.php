<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Schema\Matching;

use function array_map;
use function count;
use function explode;
use function str_ends_with;
use function str_starts_with;
use function strlen;
use function strpos;
use function strtr;

/**
 * Shared line splitting, unescaping, and per-line substring matching for Postal Address lists.
 */
trait CaseIgnoreListTrait
{
    /**
     * Postal address escapes decoded before each line is prepared (RFC 4517 §3.3.28).
     */
    private const UNESCAPE = [
        '\\24' => '$',
        '\\5C' => '\\',
        '\\5c' => '\\',
    ];

    /**
     * Splits on unescaped separators, decodes RFC 4517 §3.3.28 escapes, and prepares each line individually.
     *
     * @return non-empty-list<string>
     */
    private function preparedLines(
        StringPrep $prep,
        string $value,
    ): array {
        return array_map(
            static fn(string $line): string => $prep->prepareForEquality(strtr(
                $line,
                self::UNESCAPE,
            )),
            explode(
                '$',
                $value,
            ),
        );
    }

    /**
     * Matches prepared fragments in order without overlapping or crossing a line boundary (RFC 4517 §4.2.10).
     *
     * @param non-empty-list<string> $lines
     * @param list<string> $any
     */
    private static function linesMatch(
        array $lines,
        ?string $initial,
        array $any,
        ?string $final,
    ): bool {
        $lineIndex = 0;
        $position = 0;
        $lineCount = count($lines);

        if ($initial !== null) {
            $startsWith = str_starts_with(
                $lines[0],
                $initial,
            );

            if (!$startsWith) {
                return false;
            }

            $position = strlen($initial);
        }

        foreach ($any as $fragment) {
            $matched = false;

            while ($lineIndex < $lineCount) {
                $found = strpos(
                    $lines[$lineIndex],
                    $fragment,
                    $position,
                );

                if ($found !== false) {
                    $position = $found + strlen($fragment);
                    $matched = true;

                    break;
                }

                $lineIndex++;
                $position = 0;
            }

            if (!$matched) {
                return false;
            }
        }

        if ($final === null) {
            return true;
        }

        $lastIndex = $lineCount - 1;
        $minPosition = $lineIndex === $lastIndex
            ? $position
            : 0;
        $finalStart = strlen($lines[$lastIndex]) - strlen($final);

        return $finalStart >= $minPosition
            && str_ends_with(
                $lines[$lastIndex],
                $final,
            );
    }
}
