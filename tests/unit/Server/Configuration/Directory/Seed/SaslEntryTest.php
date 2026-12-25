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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function strlen;

final class SaslEntryTest extends TestCase
{
    public function test_each_seed_generates_a_new_secret(): void
    {
        $first = $this->seededSecret();
        $second = $this->seededSecret();

        self::assertSame(
            32,
            strlen($first),
        );
        self::assertNotSame(
            $first,
            $second,
        );
    }

    public function test_a_stored_secret_is_never_reported_as_overridden(): void
    {
        $entry = new SaslEntry();

        self::assertSame(
            [],
            $entry->overridden(
                $entry->seed(TestServerOptions::defaults()),
                TestServerOptions::defaults(),
            ),
        );
    }

    public function test_the_entry_must_keep_its_secret(): void
    {
        $entry = new SaslEntry();

        $this->expectException(InvalidArgumentException::class);

        $entry->assertValid($entry->seed(TestServerOptions::defaults())->reset(SaslEntry::SECRET));
    }

    private function seededSecret(): string
    {
        return (string) (new SaslEntry())
            ->seed(TestServerOptions::defaults())
            ->get(SaslEntry::SECRET)
            ?->firstValue();
    }
}
