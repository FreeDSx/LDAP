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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Initialization\Advisory\ReplacedSchemaAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use PHPUnit\Framework\TestCase;

final class ReplacedSchemaAdvisoryTest extends TestCase
{
    public function test_it_warns_of_the_shipped_definitions_that_stored_ones_replace(): void
    {
        self::assertEquals(
            [InitializationWarning::shippedSchemaReplaced(
                ['acmeColor'],
                ['acmeShade'],
            )],
            self::advisory(
                ['acmeColor'],
                ['acmeShade'],
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_none_are_replaced(): void
    {
        self::assertSame(
            [],
            self::advisory([])->warnings(),
        );
    }

    /**
     * @param list<string> $replaced
     * @param list<string> $broken
     */
    private static function advisory(
        array $replaced,
        array $broken = [],
    ): ReplacedSchemaAdvisory {
        return new ReplacedSchemaAdvisory(new ResolvedSchema(
            new Schema(),
            new DateTimeImmutable(),
            $replaced,
            $broken,
        ));
    }
}
