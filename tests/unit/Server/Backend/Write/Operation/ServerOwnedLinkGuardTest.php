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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ServerOwnedLinkGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ServerOwnedLinkGuardTest extends TestCase
{
    private const GROUP_DN = 'cn=team,dc=example,dc=com';

    private const MEMBER = 'cn=alice,dc=example,dc=com';

    private ServerOwnedLinkGuard $subject;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load();
        $registry = NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]);
        $linked = new LinkedAttributes($schema);
        $this->subject = new ServerOwnedLinkGuard(
            new ServerOwnedLinkTargets(
                $registry,
                $linked,
                new AttributeTypeSpelling($schema),
            ),
            $registry,
            $linked,
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function serverOwnedLinkProvider(): iterable
    {
        yield 'a member naming an entry beneath the configuration root' => [
            'member',
            ConfigDn::Manager->value,
        ];
        yield 'a member naming an entry that does not exist' => [
            'member',
            'cn=nothing,cn=config',
        ];
        yield 'a see also' => [
            'seeAlso',
            ConfigDn::Limits->value,
        ];
        yield 'a unique member carrying a uid' => [
            'uniqueMember',
            "cn=manager,cn=config#'0101'B",
        ];
    }

    #[DataProvider('serverOwnedLinkProvider')]
    public function test_an_entry_added_linking_into_a_server_owned_context_is_refused(
        string $attribute,
        string $value,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('"' . $attribute . '"');

        $this->subject->assertAddable($this->group([$attribute => [$value]]));
    }

    #[DataProvider('serverOwnedLinkProvider')]
    public function test_a_link_an_update_adds_into_a_server_owned_context_is_refused(
        string $attribute,
        string $value,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertLinkable(
            $this->group(),
            $this->group([$attribute => [$value]]),
            new LinkDelta([strtolower($attribute) => [$value]]),
        );
    }

    public function test_an_update_rewriting_every_link_is_judged_on_the_links_it_adds(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertLinkable(
            $this->group(['seeAlso' => [self::MEMBER]]),
            $this->group(['seeAlso' => [ConfigDn::Manager->value]]),
            new LinkDelta(),
        );
    }

    public function test_an_update_rewriting_every_link_leaves_a_link_the_entry_already_held_alone(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertLinkable(
            $this->group(['seeAlso' => [ConfigDn::Manager->value]]),
            $this->group([
                'seeAlso' => [ConfigDn::Manager->value],
                'description' => ['changed'],
            ]),
            new LinkDelta(),
        );
    }

    public function test_an_update_storing_an_entry_read_without_its_links_is_not_judged(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertLinkable(
            $this->group(),
            $this->group(['seeAlso' => [ConfigDn::Manager->value]]),
            LinkDelta::untouched(),
        );
    }

    public function test_a_link_an_update_only_removes_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertLinkable(
            $this->group(['member' => [ConfigDn::Manager->value]]),
            $this->group(),
            new LinkDelta(
                [],
                ['member' => [ConfigDn::Manager->value]],
            ),
        );
    }

    public function test_an_entry_linking_within_the_directory_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable($this->group(['member' => [self::MEMBER]]));
    }

    public function test_an_entry_within_a_server_owned_context_may_link_within_it(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable(Entry::fromArray(
            ConfigDn::Manager->value,
            [
                'cn' => ['manager'],
                'seeAlso' => [ConfigDn::Limits->value],
            ],
        ));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private function group(array $attributes = []): Entry
    {
        return Entry::fromArray(
            self::GROUP_DN,
            ['cn' => ['team']] + $attributes,
        );
    }
}
