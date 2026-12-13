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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\TestCase;

use function in_array;
use function str_repeat;

final class EntryLocatorTest extends TestCase
{
    public function test_it_walks_top_down_and_stops_at_the_first_missing_level(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            ['dc=example,dc=com', 'ou=people,dc=example,dc=com'],
            $checked,
        );
        $deep = new Dn(str_repeat(
            'a=1,',
            500,
        ) . 'OU=People,DC=Example,DC=Com');

        $matched = $this->matchedDnFor(
            $subject,
            $deep,
        );

        self::assertSame(
            'OU=People,DC=Example,DC=Com',
            $matched?->toString(),
        );
        self::assertSame(
            [
                'dc=example,dc=com',
                'ou=people,dc=example,dc=com',
                'a=1,ou=people,dc=example,dc=com',
            ],
            $checked,
        );
    }

    public function test_it_returns_null_with_no_storage_reads_outside_any_naming_context(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            ['dc=example,dc=com'],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn(str_repeat(
                'a=1,',
                200,
            ) . 'dc=other,dc=org'),
        );

        self::assertNull($matched);
        self::assertCount(
            0,
            $checked,
        );
    }

    public function test_it_returns_null_with_no_storage_reads_when_the_missing_dn_is_the_suffix_itself(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            [],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn('dc=example,dc=com'),
        );

        self::assertNull($matched);
        self::assertCount(
            0,
            $checked,
        );
    }

    public function test_it_returns_null_when_the_naming_context_root_is_not_stored(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            [],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn('cn=missing,ou=people,dc=example,dc=com'),
        );

        self::assertNull($matched);
        self::assertSame(
            ['dc=example,dc=com'],
            $checked,
        );
    }

    public function test_it_matches_ancestors_under_cn_config(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            [ConfigDn::Root->value],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn('cn=missing,CN=Config'),
        );

        self::assertSame(
            'CN=Config',
            $matched?->toString(),
        );
    }

    public function test_it_preserves_escaped_and_multivalued_rdns_in_matched_dn(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            [
                'dc=example,dc=com',
                Dn::normalized('SN=C+CN=A\,B,DC=Example,DC=Com'),
            ],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn('cn=leaf,SN=C+CN=A\,B,DC=Example,DC=Com'),
        );

        self::assertSame(
            'SN=C+CN=A\,B,DC=Example,DC=Com',
            $matched?->toString(),
        );
    }

    public function test_it_returns_null_for_a_malformed_dn_inside_a_naming_context(): void
    {
        $checked = [];
        $subject = $this->subjectWith(
            ['dc=example,dc=com'],
            $checked,
        );

        $matched = $this->matchedDnFor(
            $subject,
            new Dn('nonsense,dc=example,dc=com'),
        );

        self::assertNull($matched);
        self::assertCount(
            0,
            $checked,
        );
    }

    /**
     * @param list<string> $existing
     * @param list<string> $checked
     */
    private function subjectWith(
        array $existing,
        array &$checked,
    ): EntryLocator {
        $reader = $this->createMock(ReadEntryInterface::class);
        $reader
            ->method('exists')
            ->willReturnCallback(static function (Dn $dn) use ($existing, &$checked): bool {
                $key = $dn->normalizedString();
                $checked[] = $key;

                return in_array(
                    $key,
                    $existing,
                    true,
                );
            });

        return new EntryLocator(
            $reader,
            NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
        );
    }

    private function matchedDnFor(
        EntryLocator $subject,
        Dn $dn,
    ): ?Dn {
        try {
            $subject->throwNoSuchObject($dn);
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::NO_SUCH_OBJECT,
                $e->getCode(),
            );

            return $e->getMatchedDn();
        }
    }
}
