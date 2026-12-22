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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Search;

use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use PHPUnit\Framework\TestCase;

final class SearchReadOptionsTest extends TestCase
{
    public function test_by_default_it_reads_the_whole_result_with_derived_attributes_under_the_backend_limits(): void
    {
        $read = new SearchReadOptions();

        self::assertNull($read->limits);
        self::assertNull($read->slice);
        self::assertSame(
            SearchAttributes::Requested,
            $read->attributes,
        );
    }
}
