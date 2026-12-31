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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_filter;
use function array_map;
use function array_values;

final class ConfigSectionsTest extends TestCase
{
    use ServerContainerTrait;

    private ConfigSections $subject;

    protected function setUp(): void
    {
        $this->subject = new ConfigSections([
            new LimitsSection(),
            new AccessSection(),
        ]);
    }

    #[DataProvider('dnProvider')]
    public function test_only_a_section_a_rule_beneath_one_or_a_schema_holds_settings(
        string $dn,
        bool $holdsSettings,
    ): void {
        self::assertSame(
            $holdsSettings,
            $this->subject->holdSettingsAt(new Dn($dn)),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function dnProvider(): iterable
    {
        yield 'a section in another case' => [
            'CN=Limits,CN=Shared',
            true,
        ];
        yield 'an access rule' => [
            'cn=a rule,' . ConfigDn::Access->value,
            true,
        ];
        yield 'a search limit rule' => [
            'cn=a rule,' . ConfigDn::Limits->value,
            true,
        ];
        yield 'a schema' => [
            'cn=acme,' . ConfigDn::Schemas->value,
            true,
        ];
        yield 'a node' => [
            'cn=edge1,' . ConfigDn::Nodes->value,
            false,
        ];
    }

    public function test_every_section_the_server_serves_is_held_in_the_shared_subtree(): void
    {
        $shared = ConfigDn::Shared->dn();
        $sections = $this->containerFor(EntryFixture::inMemoryStorage())
            ->get(ConfigSections::class)
            ->all();

        self::assertSame(
            [],
            array_values(array_map(
                static fn(ConfigSectionInterface $section): string => $section->dn()->toString(),
                array_filter(
                    $sections,
                    static fn(ConfigSectionInterface $section): bool => !$section->dn()->getParent()?->equals($shared),
                ),
            )),
        );
    }
}
