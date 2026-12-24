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

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\SubtreeTargetMatcher;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddedLinkGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\LinkTargetVisibility;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function strtolower;

final class AddedLinkGuardTest extends TestCase
{
    private const GROUP_DN = 'cn=team,dc=example,dc=com';

    private const MEMBER = 'cn=alice,dc=example,dc=com';

    private const HIDDEN = 'cn=hank,ou=hidden,dc=example,dc=com';

    private AddedLinkGuard $subject;

    private WriteContext $writer;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load());
        $registry = NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]);
        $linked = new LinkedAttributes($schema);
        $spelling = new AttributeTypeSpelling($schema);
        $searchRules = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    new AnySubjectMatcher(),
                    new SubtreeTargetMatcher('ou=hidden,dc=example,dc=com'),
                    OperationType::Search,
                ),
                OperationRule::deny(
                    new AnySubjectMatcher(),
                    new SubtreeTargetMatcher('cn=config'),
                    OperationType::Search,
                ),
                OperationRule::deny(
                    new AnySubjectMatcher(),
                    new SubtreeTargetMatcher(ConfigDn::Shared->value),
                    OperationType::Search,
                ),
                OperationRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));
        $this->subject = new AddedLinkGuard(
            new ServerOwnedLinkTargets(
                $registry,
                $linked,
                $spelling,
            ),
            $registry,
            $linked,
            new LinkTargetVisibility(
                $searchRules,
                $linked,
                $spelling,
            ),
        );
        $this->writer = new WriteContext(
            BindToken::fromDn('cn=writer,dc=example,dc=com'),
            new ControlBag(),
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
        yield 'an assignment of a system policy' => [
            'freeDSxPasswordPolicy',
            ConfigDn::ManagerPolicy->value,
        ];
        yield 'a tagged assignment of a shared policy' => [
            'freeDSxPasswordPolicy;x-tag',
            ConfigDn::DefaultPasswordPolicy->value,
        ];
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function hiddenLinkProvider(): iterable
    {
        yield 'a member naming an entry that exists' => [
            'member',
            self::HIDDEN,
        ];
        yield 'a member naming an entry that does not' => [
            'member',
            'cn=nobody,ou=hidden,dc=example,dc=com',
        ];
        yield 'a member spelling its types otherwise' => [
            'member',
            'cn=hank,2.5.4.11=hidden,dc=example,dc=com',
        ];
        yield 'a tagged member' => [
            'member;x-tag',
            self::HIDDEN,
        ];
        yield 'a unique member carrying a uid' => [
            'uniqueMember',
            self::HIDDEN . "#'0101'B",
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

        $this->subject->assertAddable(
            $this->group([$attribute => [$value]]),
            $this->writer,
        );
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
            $this->writer,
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
            $this->writer,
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
            $this->writer,
        );
    }

    public function test_an_update_storing_an_entry_read_without_its_links_is_not_judged(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertLinkable(
            $this->group(),
            $this->group(['seeAlso' => [ConfigDn::Manager->value]]),
            LinkDelta::untouched(),
            $this->writer,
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
            $this->writer,
        );
    }

    public function test_an_entry_linking_within_the_directory_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable(
            $this->group(['member' => [self::MEMBER]]),
            $this->writer,
        );
    }

    public function test_an_entry_within_a_server_owned_context_may_link_within_it(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable(
            Entry::fromArray(
                ConfigDn::Manager->value,
                [
                    'cn' => ['manager'],
                    'seeAlso' => [ConfigDn::Limits->value],
                ],
            ),
            WriteContext::system(
                new SystemToken(),
                new ControlBag(),
            ),
        );
    }

    #[DataProvider('hiddenLinkProvider')]
    public function test_an_entry_added_linking_to_an_entry_the_writer_may_not_see_is_refused(
        string $attribute,
        string $value,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertAddable(
            $this->group([$attribute => [$value]]),
            $this->writer,
        );
    }

    #[DataProvider('hiddenLinkProvider')]
    public function test_a_link_an_update_adds_to_an_entry_the_writer_may_not_see_is_refused(
        string $attribute,
        string $value,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertLinkable(
            $this->group(),
            $this->group([$attribute => [$value]]),
            new LinkDelta([strtolower($attribute) => [$value]]),
            $this->writer,
        );
    }

    public function test_an_update_keeping_a_held_link_to_an_entry_the_writer_may_not_see_is_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertLinkable(
            $this->group(['member' => [self::HIDDEN]]),
            $this->group(['member' => [self::HIDDEN, self::MEMBER]]),
            new LinkDelta(),
            $this->writer,
        );
    }

    public function test_the_servers_own_write_may_link_to_an_entry_the_writer_may_not_see(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable(
            $this->group(['member' => [self::HIDDEN]]),
            WriteContext::system(
                new SystemToken(),
                new ControlBag(),
            ),
        );
    }

    public function test_a_server_owned_link_the_writer_may_not_see_is_refused_as_server_owned(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertAddable(
            $this->group(['member' => [ConfigDn::Manager->value]]),
            $this->writer,
        );
    }

    public function test_a_shared_policy_the_writer_may_not_see_can_be_assigned(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable(
            $this->group(['freeDSxPasswordPolicy' => [ConfigDn::DefaultPasswordPolicy->value]]),
            $this->writer,
        );
    }

    public function test_a_policy_elsewhere_the_writer_may_not_see_cannot_be_assigned(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertAddable(
            $this->group(['freeDSxPasswordPolicy' => [self::HIDDEN]]),
            $this->writer,
        );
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
