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

namespace Tests\Performance\FreeDSx\Ldap\Config;

use function intdiv;
use function max;

/**
 * How the search operations shape their requests.
 */
final readonly class SearchSettings
{
    use AssertsSettingsTrait;

    public const DEFAULT_SIZE_LIMIT = 500;

    public const DEFAULT_VALUE = 'seed-1';

    /**
     * A sorted search typically models one bounded display page.
     */
    public const DEFAULT_SORT_SIZE_LIMIT = 50;

    /**
     * @param int $sizeLimit Limits the list and subtree searches, 0 for none, and sizes each page and VLV window.
     * @param string $value The cn prefix the subtree searches filter on.
     * @param ?string $attributes A CSV list, ALL or 1.1, or null to request every attribute.
     * @param ?string $sortOrderingRule The rule the sorted searches name for sn, or null to name none.
     */
    public function __construct(
        public int $sizeLimit = self::DEFAULT_SIZE_LIMIT,
        public string $value = self::DEFAULT_VALUE,
        public int $sortSizeLimit = self::DEFAULT_SORT_SIZE_LIMIT,
        public ?string $attributes = null,
        public bool $attributesOnly = false,
        public ?string $sortOrderingRule = null,
    ) {
        self::assertNonNegative(
            'search-size-limit',
            $sizeLimit,
        );
        self::assertNonNegative(
            'search-sort-size-limit',
            $sortSizeLimit,
        );
    }

    /**
     * The cn prefix matching 1,111 seeded entries once at least 1,999 are seeded, and fewer below that.
     */
    public static function valueFor(int $seedEntries): string
    {
        // seed-K names K, K0-K9, K00-K99 and K000-K999, all seeded while K000-K999 stays within the count.
        return 'seed-' . max(
            1,
            intdiv(
                $seedEntries + 1,
                1000,
            ) - 1,
        );
    }
}
