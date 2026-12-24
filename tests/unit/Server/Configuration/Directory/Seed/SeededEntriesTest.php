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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SystemPolicyEntry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SeededEntriesTest extends TestCase
{
    private SeededEntries $subject;

    protected function setUp(): void
    {
        $this->subject = new SeededEntries([
            new SectionSeededEntry(new SearchLimitsSection()),
            SystemPolicyEntry::forManager(),
            new ManagerEntry(),
        ]);
    }

    public function test_a_seeded_entry_is_recognised_however_its_name_is_cased(): void
    {
        self::assertTrue($this->subject->isSeededEntry(new Dn('CN=Manager,CN=Config')));
    }

    public function test_a_change_to_a_setting_marks_it_as_seeded_once(): void
    {
        $entry = Entry::fromArray(
            ConfigDn::Limits->value,
            [SeededEntryInitializer::SEEDED_SETTING => ['freeDSxLimitSize']],
        );

        $this->subject->markChangedSettings(
            $entry,
            [
                Change::reset('freeDSxLimitLinkedValues'),
                Change::replace(
                    'freeDSxLimitSize',
                    '5',
                ),
                Change::replace(
                    'description',
                    'not a setting',
                ),
            ],
        );

        self::assertSame(
            ['freeDSxLimitSize', 'freeDSxLimitLinkedValues'],
            $entry->get(SeededEntryInitializer::SEEDED_SETTING)?->getValues(),
        );
    }

    public function test_a_change_outside_every_seeded_entry_marks_nothing(): void
    {
        $entry = Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['cn' => ['user']],
        );

        $this->subject->markChangedSettings(
            $entry,
            [Change::replace(
                'freeDSxLimitSize',
                '5',
            )],
        );

        self::assertFalse($entry->has(SeededEntryInitializer::SEEDED_SETTING));
    }

    public function test_an_entry_beneath_a_seeded_entry_is_not_seeded(): void
    {
        self::assertFalse($this->subject->isSeededEntry(new Dn('cn=extra,cn=manager,cn=config')));
    }

    public function test_a_section_entry_holding_a_value_its_section_refuses_is_a_constraint_violation(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('freeDSxLimitSize');

        $this->subject->assertValid(Entry::fromArray(
            ConfigDn::Limits->value,
            ['freeDSxLimitSize' => ['-1']],
        ));
    }

    public function test_a_manager_policy_that_is_no_usable_policy_is_a_constraint_violation(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertValid(SystemPolicyEntry::forManager()
            ->seed(TestServerOptions::defaults())
            ->reset('pwdAttribute'));
    }

    #[DataProvider('settingsUnderAnOption')]
    public function test_a_setting_under_an_option_is_a_constraint_violation(Entry $updated): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('cannot carry options');

        $this->subject->assertValid($updated);
    }

    /**
     * @return array<string, array{Entry}>
     */
    public static function settingsUnderAnOption(): array
    {
        return [
            'a section setting' => [Entry::fromArray(
                ConfigDn::Limits->value,
                ['freeDSxLimitSize;x-a' => ['5']],
            )],
            'the manager policy pointer' => [Entry::fromArray(
                ConfigDn::Manager->value,
                ['pwdPolicySubentry;x-a' => [ConfigDn::ManagerPolicy->value]],
            )],
        ];
    }

    public function test_an_entry_outside_every_seeded_entry_is_not_held_to_one(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid(Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['freeDSxLimitSize' => ['-1']],
        ));
    }
}
