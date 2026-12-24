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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Initialization\Advisory\AdministratorsRefuseEveryoneAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AdministratorsRefuseEveryoneAdvisoryTest extends TestCase
{
    private const BASE = 'dc=foo,dc=bar';

    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    #[DataProvider('refusesEveryoneProvider')]
    public function test_it_warns_when_the_administrators_match_any_account_under_the_base(
        array $administrators,
        string $base,
    ): void {
        self::assertEquals(
            [InitializationWarning::refusesCredentials(ConfigRefusesCredentialsReason::AdministratorsMatchEveryone)],
            self::advisory(
                $administrators,
                $base,
            )->warnings(),
        );
    }

    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    #[DataProvider('refusesSomeProvider')]
    public function test_it_does_not_warn_when_the_administrators_match_only_some_accounts(array $administrators): void
    {
        self::assertSame(
            [],
            self::advisory(
                $administrators,
                self::BASE,
            )->warnings(),
        );
    }

    /**
     * @return iterable<string, array{list<SubjectMatcherInterface>, string}>
     */
    public static function refusesEveryoneProvider(): iterable
    {
        yield 'anyone' => [[Subject::anyone()], self::BASE];
        yield 'authenticated' => [[Subject::authenticated()], self::BASE];
        yield 'self' => [[Subject::self()], self::BASE];
        yield 'subtree at the base' => [[Subject::dnSubtree(self::BASE)], self::BASE];
        yield 'subtree above the base' => [[Subject::dnSubtree('dc=bar')], self::BASE];
        yield 'subtree at a root base' => [[Subject::dnSubtree('')], ''];
        yield 'subtree spelled by an alias' => [[Subject::dnSubtree('domainComponent=foo,dc=bar')], self::BASE];
        yield 'one of several' => [[Subject::dn('cn=admin,dc=foo,dc=bar'), Subject::authenticated()], self::BASE];
    }

    /**
     * @return iterable<string, array{list<SubjectMatcherInterface>}>
     */
    public static function refusesSomeProvider(): iterable
    {
        yield 'none' => [[]];
        yield 'dn' => [[Subject::dn('cn=admin,dc=foo,dc=bar')]];
        yield 'deeper subtree' => [[Subject::dnSubtree('ou=admins,dc=foo,dc=bar')]];
        yield 'group' => [[Subject::group('cn=admins,dc=foo,dc=bar')]];
        yield 'callback' => [[Subject::callback(static fn(): bool => true)]];
        yield 'anonymous' => [[Subject::anonymous()]];
    }

    public function test_it_warns_once_however_many_administrators_match_any_account(): void
    {
        self::assertCount(
            1,
            self::advisory(
                [Subject::anyone(), Subject::authenticated(), Subject::self()],
                self::BASE,
            )->warnings(),
        );
    }

    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    private static function advisory(
        array $administrators,
        string $base,
    ): AdministratorsRefuseEveryoneAdvisory {
        $schema = SchemaResource::Core->load();

        return new AdministratorsRefuseEveryoneAdvisory(
            $administrators,
            new Dn($base),
            new AclRuleNames(
                $schema,
                new AttributeTypeSpelling($schema),
            ),
        );
    }
}
