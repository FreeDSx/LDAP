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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_map;

final class LimitRuleKindTest extends TestCase
{
    private InMemoryStorage $storage;

    private LimitRuleKind $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new LimitRuleKind(
            new StoredLimitRules($this->storage),
            new LimitRuleRegistrations(),
            [],
        );
    }

    public function test_it_has_none_stored_until_the_first_rule_is(): void
    {
        self::assertFalse($this->subject->hasStored());

        $this->storage->store(EntryFixture::withUuid(LimitRuleFixture::entry('hr sync')));

        self::assertTrue($this->subject->hasStored());
        self::assertSame(
            [LimitRuleFixture::dn('hr sync')],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $this->subject->stored(),
            ),
        );
    }

    public function test_a_rule_without_a_limit_is_not_valid(): void
    {
        $this->expectException(OperationException::class);

        $this->subject->assertValid(LimitRuleFixture::entry(
            'a rule',
            [LimitRuleFixture::SIZE => []],
        ));
    }
}
