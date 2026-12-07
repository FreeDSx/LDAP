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

namespace FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Protocol\Decoder\Filter\FilterDecoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Schema\Text;

use function ceil;
use function intdiv;
use function max;
use function min;
use function preg_match;
use function strlen;

/**
 * What a decoded request holds: what decoding it allocated, and the prepared copies of the values it asserts.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class HeldRequestSize
{
    /**
     * What SQL translation keeps per search filter leaf while it streams, beyond the rest of the charge in any shape.
     */
    public const SQL_BYTES_PER_SEARCH_LEAF = 1_536;

    /**
     * The most a byte of a request holds decoded, or in one prepared copy: a value one byte past a page takes two.
     */
    private const WORST_BYTES_PER_COPY = 2.02;

    /**
     * What a filter's plan holds for each element of the request beyond the copies of its values.
     */
    private const PLAN_BYTES_PER_ELEMENT = 120;

    /**
     * What a filter's plan and link witness hold once for a request, whatever its size.
     */
    private const PLAN_BYTES_PER_REQUEST = 1_024;

    /**
     * A value ending in a uid has its name split off once each by the plan, the link witness and an SQL parameter.
     */
    private const UID_VALUE_COPIES = 3;

    /**
     * A value ending in a uid, or in a name whose canonical form ends like one: each later step splits its name off.
     */
    private const UID_SUFFIX = "/(?:#|\\\\23)'[01]*'[Bb]\\s*\$/D";

    /**
     * A prepared form joined from pieces is allocated up to this many bytes past its length.
     */
    private const JOINED_SLACK_BYTES = 7;

    /**
     * The tag and the longest length the decoder accepts around a request's content, framing the size limit leaves out.
     */
    private const PDU_HEADER_BYTES = 9;

    /**
     * The most valid UTF-8 grows when prepared, since NFKC expands some characters elevenfold.
     */
    private const UNICODE_EXPANSION = 11;

    /**
     * The most other values grow when prepared: a DN escapes special characters and raw bytes, and OIDs become names.
     */
    private const ESCAPE_EXPANSION = 4;

    /**
     * An ASCII value holding a character a DN escapes, an RDN value led by a '#', or an RDN typed by an OID.
     */
    private const GROWING_ASCII = '/["\\\\;<>\x00-\x1F\x7F]|(?:^|[,+])\s*\d+(?:\.\d+)+\s*=|=\s*#/';

    /**
     * @param bool $preparesValues whether asserted values are prepared and planned, not passed to another server.
     * @param int $bytesPerSearchLeaf what the storage keeps for each leaf of a search filter while the search streams.
     */
    public function __construct(
        private readonly bool $preparesValues = true,
        private readonly int $bytesPerSearchLeaf = 0,
    ) {}

    /**
     * The most any request of the bytes and elements holds decoded, its values prepared as often as any value is kept.
     */
    public function worstCase(
        int $bytes,
        int $elements,
    ): int {
        return self::worstAt(
            $bytes,
            $elements,
            $this->preparesValues
                ? self::UID_VALUE_COPIES
                : 1,
        );
    }

    /**
     * The most the largest request allowed holds, without bound when requests have no size limit.
     */
    public function largestHeld(
        int $maxRequestSize,
        int $maxRequestElements,
    ): int {
        if ($maxRequestSize === 0) {
            return PHP_INT_MAX;
        }
        $mostElements = self::mostElements(
            $maxRequestSize,
            $maxRequestElements,
        );
        $mostLeaves = min(
            FilterDecoder::MAX_ITEMS,
            $mostElements,
        );

        return $this->worstCase(
            $maxRequestSize + self::PDU_HEADER_BYTES,
            $mostElements,
        ) + $mostLeaves * $this->bytesPerSearchLeaf;
    }

    /**
     * The bytes to count for the request, from what decoding it allocated or 0 when that was not read.
     */
    public function of(
        LdapMessageRequest $request,
        int $bytes,
        int $elements,
        int $allocated,
    ): int {
        $values = AssertionValues::of($request);
        [$copies, $expansion, $mostCopies] = $this->preparedOf($values);
        $worst = self::worstAt(
            $bytes,
            $elements,
            $mostCopies,
        );
        $floor = HeldRequests::estimate(
            ($values === [] ? 1 : 2) * $bytes,
            $elements,
        );
        $plan = $values !== [] && $this->preparesValues
            ? $elements * self::PLAN_BYTES_PER_ELEMENT + self::PLAN_BYTES_PER_REQUEST
            : 0;
        $prepared = $copies + $plan;
        // A reading past the worst case, as when a collection hid part of it, is charged the worst case.
        $measured = $allocated >= $worst - $prepared
            ? $worst
            : $allocated + $prepared;

        return min(
            $worst,
            max(
                $floor,
                $measured,
            ),
        ) + $expansion + $this->translatedLeavesOf($request);
    }

    /**
     * The most a request of the bytes and elements holds decoded, with each value prepared as often as the copies.
     */
    private static function worstAt(
        int $bytes,
        int $elements,
        int $copies,
    ): int {
        return (int) ceil($bytes * self::WORST_BYTES_PER_COPY * (1 + $copies))
            + $elements * HeldRequests::DECODED_BYTES_PER_ELEMENT
            + self::PLAN_BYTES_PER_REQUEST;
    }

    /**
     * What the storage keeps for the search filter's leaves while the search streams.
     */
    private function translatedLeavesOf(LdapMessageRequest $request): int
    {
        return $this->bytesPerSearchLeaf === 0
            ? 0
            : $this->bytesPerSearchLeaf * SearchFilterLeaves::of($request);
    }

    /**
     * The most elements the largest request allowed can carry, at most one for every two of its bytes.
     */
    private static function mostElements(
        int $maxRequestSize,
        int $maxRequestElements,
    ): int {
        $mostBySize = intdiv(
            $maxRequestSize,
            2,
        );

        return $maxRequestElements === 0
            ? $mostBySize
            : min(
                $maxRequestElements,
                $mostBySize,
            );
    }

    /**
     * What the values' copies take as given, what growing values add on top, and the most copies of any value.
     *
     * @param list<string> $values
     *
     * @return array{int, int, int}
     */
    private function preparedOf(array $values): array
    {
        $copies = 0;
        $expansion = 0;
        $mostCopies = 1;

        foreach ($values as $value) {
            $count = $this->copiesOf($value);
            $mostCopies = max(
                $mostCopies,
                $count,
            );
            $length = strlen($value);
            $copy = HeapAllocation::ofString($length + self::JOINED_SLACK_BYTES);
            $copies += $count * $copy;
            $factor = $this->preparesValues
                ? self::expansionOf($value)
                : 1;

            if ($factor > 1) {
                $grown = HeapAllocation::ofString($factor * $length + self::JOINED_SLACK_BYTES);
                $expansion += $count * ($grown - $copy);
            }
        }

        return [$copies, $expansion, $mostCopies];
    }

    /**
     * A value is kept in one more copy, and a value ending in a uid in one for each place that splits its name off.
     */
    private function copiesOf(string $value): int
    {
        if (!$this->preparesValues) {
            return 1;
        }

        $endsInUid = preg_match(
            self::UID_SUFFIX,
            $value,
        );

        return $endsInUid === 1
            ? self::UID_VALUE_COPIES
            : 1;
    }

    private static function expansionOf(string $value): int
    {
        if (preg_match('/[\x80-\xFF]/', $value) === 1) {
            return Text::isUtf8($value)
                ? self::UNICODE_EXPANSION
                : self::ESCAPE_EXPANSION;
        }

        $grows = preg_match(
            self::GROWING_ASCII,
            $value,
        );

        return $grows === 1
            ? self::ESCAPE_EXPANSION
            : 1;
    }
}
