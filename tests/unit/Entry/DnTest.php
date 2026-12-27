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

namespace Tests\Unit\FreeDSx\Ldap\Entry;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WeakReference;

class DnTest extends TestCase
{
    private Dn $subject;

    protected function setUp(): void
    {
        $this->subject = new Dn('cn=fo\,o, dc=local,dc=example');
    }

    public function test_it_should_get_all_pieces_as_an_array_of_RDNs(): void
    {
        self::assertEquals(
            [
                new Rdn("cn", "fo\,o"),
                new Rdn("dc", "local"),
                new Rdn("dc", "example"),
            ],
            $this->subject->toArray(),
        );
    }

    public function test_it_should_get_the_parent_dn(): void
    {
        self::assertSame(
            'dc=local,dc=example',
            $this->subject->getParent()?->toString(),
        );
    }

    public function test_it_should_get_the_rdn(): void
    {
        self::assertEquals(
            new Rdn('cn', 'fo\,o'),
            $this->subject->getRdn(),
        );
    }

    public function test_it_should_return_a_count(): void
    {
        self::assertEquals(
            3,
            $this->subject->count(),
        );
    }

    public function test_it_should_get_the_string_representation(): void
    {
        self::assertSame(
            'cn=fo\,o, dc=local,dc=example',
            $this->subject->toString(),
        );
    }

    #[DataProvider('rdnParentProvider')]
    public function test_it_builds_a_dn_from_an_rdn_and_a_parent(
        ?Dn $parent,
        string $expected,
    ): void {
        self::assertSame(
            $expected,
            Dn::fromRdn(new Rdn('cn', 'foo'), $parent)->toString(),
        );
    }

    /**
     * @return iterable<string, array{?Dn, string}>
     */
    public static function rdnParentProvider(): iterable
    {
        yield 'a parent to sit beneath' => [
            new Dn('dc=foo,dc=bar'),
            'cn=foo,dc=foo,dc=bar',
        ];
        yield 'no parent' => [
            null,
            'cn=foo',
        ];
        // RFC 4511 4.9 lets a rename name the root DSE as the new superior.
        yield 'the root dse as the parent' => [
            new Dn(''),
            'cn=foo',
        ];
    }

    public function test_only_the_zero_length_dn_names_the_root_dse(): void
    {
        self::assertTrue((new Dn(''))->isRootDse());
        self::assertFalse($this->subject->isRootDse());
        self::assertFalse((new Dn('dc=foo'))->isRootDse());
    }

    public function test_it_should_check_if_it_is_a_valid_dn(): void
    {
        self::assertTrue(Dn::isValid('cn=foo,dc=bar,dc=foo'));
        self::assertFalse(Dn::isValid('foo'));
        self::assertTrue(Dn::isValid(''));
    }

    /**
     * @param non-empty-string $dn
     */
    #[DataProvider('invalidAttributeTypeProvider')]
    public function test_an_attribute_type_outside_the_rfc_4514_grammar_is_invalid(string $dn): void
    {
        self::assertFalse(Dn::isValid($dn));
    }

    /**
     * @return iterable<string, array{non-empty-string}>
     */
    public static function invalidAttributeTypeProvider(): iterable
    {
        yield 'empty type' => [
            '=foo',
        ];
        yield 'punctuation only' => [
            '!!!=bar',
        ];
        yield 'inner space' => [
            'cn foo=bar',
        ];
        yield 'leading digit' => [
            '1cn=bar',
        ];
        yield 'underscore' => [
            'user_id=bar',
        ];
        yield 'attribute option' => [
            'cn;lang-en=bar',
        ];
        yield 'oid with a leading zero arc' => [
            '1.03.6=bar',
        ];
        yield 'undotted numeric oid' => [
            '2=bar',
        ];
        yield 'null byte leading the dn' => [
            "\0cn=alice,dc=example",
        ];
        yield 'null byte after a comma' => [
            "cn=alice,\0dc=example",
        ];
        yield 'null byte before the equals sign' => [
            "cn\0=alice,dc=example",
        ];
        yield 'null byte in a multivalued rdn type' => [
            "cn=alice+sn\0=smith,dc=example",
        ];
        yield 'tab after a comma' => [
            "cn=alice,\tdc=example",
        ];
        yield 'tab before the equals sign' => [
            "cn\t=alice,dc=example",
        ];
        yield 'line feed after a comma' => [
            "cn=alice,\ndc=example",
        ];
        yield 'line feed before the equals sign' => [
            "cn\n=alice,dc=example",
        ];
        yield 'line feed in a multivalued rdn type' => [
            "cn=alice+sn\n=smith,dc=example",
        ];
        yield 'carriage return after a comma' => [
            "cn=alice,\rdc=example",
        ];
        yield 'vertical tab after a comma' => [
            "cn=alice,\x0Bdc=example",
        ];
    }

    public function test_a_raw_null_byte_in_a_value_is_invalid(): void
    {
        self::assertFalse(Dn::isValid("cn=a\0b,dc=x"));
    }

    public function test_the_escaped_null_form_stays_valid(): void
    {
        self::assertTrue(Dn::isValid('cn=a\00b,dc=x'));
    }

    public function test_a_hexpair_escaping_a_non_utf8_octet_parses_but_is_not_utf8(): void
    {
        $dn = new Dn('userPassword=\FF,dc=x');

        self::assertTrue(Dn::isValid('userPassword=\FF,dc=x'));
        self::assertFalse($dn->isUtf8());
    }

    #[DataProvider('hexpairBesideRawOctetProvider')]
    public function test_a_hexpair_beside_a_raw_octet_is_not_utf8_though_it_unescapes_to_utf8(string $dn): void
    {
        self::assertFalse((new Dn($dn))->isUtf8());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function hexpairBesideRawOctetProvider(): iterable
    {
        yield 'a hexpair before a raw octet' => ['cn=\C3' . "\xA9" . ',dc=x'];
        yield 'a raw octet before a hexpair' => ["cn=\xC3" . '\A9,dc=x'];
    }

    #[DataProvider('utf8DnProvider')]
    public function test_a_dn_naming_utf8_raw_or_by_hexpairs_is_utf8(string $dn): void
    {
        self::assertTrue((new Dn($dn))->isUtf8());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function utf8DnProvider(): iterable
    {
        yield 'raw' => ['cn=José,dc=x'];
        yield 'by hexpairs' => ['cn=Jos\C3\A9,dc=x'];
    }

    public function test_the_hexstring_value_form_is_refused(): void
    {
        self::assertFalse(Dn::isValid('cn=#0C03616263,dc=x'));
    }

    public function test_an_escaped_leading_sharp_is_still_a_valid_value(): void
    {
        self::assertTrue(Dn::isValid('cn=\23abc,dc=x'));
    }

    /**
     * @param non-empty-string $dn
     */
    #[DataProvider('validAttributeTypeProvider')]
    public function test_an_attribute_type_within_the_rfc_4514_grammar_is_valid(string $dn): void
    {
        self::assertTrue(Dn::isValid($dn));
    }

    /**
     * @return iterable<string, array{non-empty-string}>
     */
    public static function validAttributeTypeProvider(): iterable
    {
        yield 'descr' => [
            'cn=bar',
        ];
        yield 'descr with a hyphen and digits' => [
            'x-my-attr2=bar',
        ];
        yield 'numeric oid' => [
            '2.5.4.3=bar',
        ];
        yield 'numeric oid with a zero arc' => [
            '2.5.0.3=bar',
        ];
        yield 'spaces around a type' => [
            'cn =alice, dc=example',
        ];
        yield 'spaces around a multivalued rdn separator' => [
            'cn=alice + sn=smith,dc=example',
        ];
    }

    public function test_spaces_around_attribute_types_are_not_part_of_their_names(): void
    {
        $parsedRDNs = (new Dn('cn =alice + sn =smith, dc =example'))->toArray();

        self::assertSame(
            ['cn', 'sn'],
            array_map(
                static fn(Rdn $component): string => $component->getName(),
                $parsedRDNs[0]->getAll(),
            ),
        );
        self::assertSame(
            'dc',
            $parsedRDNs[1]->getName(),
        );
    }

    public function test_it_should_handle_a_rootdse_as_a_dn(): void
    {
        $this->subject = new Dn('');

        self::assertSame(
            '',
            $this->subject->toString(),
        );
        self::assertSame(
            [],
            $this->subject->toArray(),
        );
        self::assertCount(
            0,
            $this->subject,
        );
        self::assertNull($this->subject->getParent());
    }

    public function test_normalize_returns_lowercased_copy(): void
    {
        $dn = new Dn('CN=Alice,DC=Example,DC=Com');
        $normalized = $dn->normalize();

        self::assertSame(
            'cn=alice,dc=example,dc=com',
            $normalized->toString(),
        );
        self::assertSame(
            'CN=Alice,DC=Example,DC=Com',
            $dn->toString(),
        );
    }

    public function test_normalized_string_is_the_canonical_form_as_a_string(): void
    {
        self::assertSame(
            'cn=alice,dc=example,dc=com',
            (new Dn('CN=Alice, DC=Example,DC=Com'))->normalizedString(),
        );
    }

    public function test_normalized_is_the_canonical_form_of_a_dn_string(): void
    {
        self::assertSame(
            (new Dn('CN=Alice, DC=Example,DC=Com'))->normalizedString(),
            Dn::normalized('CN=Alice, DC=Example,DC=Com'),
        );
    }

    public function test_normalized_lowercases_a_string_that_is_not_a_dn(): void
    {
        self::assertSame(
            'not a dn',
            Dn::normalized('Not A DN'),
        );
    }

    public function test_a_stored_dn_keeps_its_spelling_and_takes_the_stored_canonical_form(): void
    {
        $dn = Dn::fromStored(
            'CN=Alice,DC=Example,DC=Com',
            'cn=alice,dc=example,dc=com',
        );

        self::assertSame(
            'CN=Alice,DC=Example,DC=Com',
            $dn->toString(),
        );
        self::assertSame(
            'cn=alice,dc=example,dc=com',
            $dn->normalizedString(),
        );
    }

    public function test_a_stored_dn_already_in_canonical_form_normalizes_to_itself(): void
    {
        $dn = Dn::fromStored(
            'cn=alice,dc=example,dc=com',
            'cn=alice,dc=example,dc=com',
        );

        self::assertSame(
            $dn,
            $dn->normalize(),
        );
    }

    public function test_is_child_of_returns_true_for_direct_child(): void
    {
        $child = new Dn('cn=alice,dc=example,dc=com');

        self::assertTrue(
            $child->isChildOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_child_of_returns_false_for_grandchild(): void
    {
        $grandchild = new Dn('cn=alice,ou=people,dc=example,dc=com');

        self::assertFalse(
            $grandchild->isChildOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_child_of_returns_false_for_unrelated_dn(): void
    {
        $dn = new Dn('cn=alice,dc=other,dc=com');

        self::assertFalse(
            $dn->isChildOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_child_of_root_returns_true_for_single_component_dn(): void
    {
        self::assertTrue(
            (new Dn('dc=com'))->isChildOf(new Dn('')),
        );
    }

    public function test_is_child_of_root_returns_false_for_multi_component_dn(): void
    {
        self::assertFalse(
            (new Dn('dc=example,dc=com'))->isChildOf(new Dn('')),
        );
    }

    public function test_is_child_of_is_case_insensitive(): void
    {
        self::assertTrue(
            (new Dn('cn=alice,dc=example,dc=com'))->isChildOf(new Dn('DC=EXAMPLE,DC=COM')),
        );
    }

    public function test_is_child_of_handles_escaped_comma_in_rdn_value(): void
    {
        $child = new Dn('cn=fo\,o,dc=local,dc=example');

        self::assertTrue(
            $child->isChildOf(new Dn('dc=local,dc=example')),
        );
    }

    public function test_the_canonical_parent_drops_the_first_rdn(): void
    {
        self::assertSame(
            'ou=users,dc=example,dc=com',
            Dn::canonicalParent(Dn::normalized('CN=Alice,OU=Users,DC=Example,DC=Com')),
        );
    }

    public function test_the_canonical_parent_skips_an_escaped_comma(): void
    {
        self::assertSame(
            'dc=example,dc=com',
            Dn::canonicalParent(Dn::normalized('cn=Doe\,John,dc=example,dc=com')),
        );
    }

    public function test_the_canonical_parent_of_a_single_rdn_is_the_root_dse(): void
    {
        self::assertSame(
            '',
            Dn::canonicalParent('dc=com'),
        );
    }

    /**
     * A doubled backslash escapes itself, so the comma after it separates RDNs.
     */
    public function test_an_escaped_backslash_ends_the_rdn_at_the_following_comma(): void
    {
        $dn = new Dn('cn=evil\\\\,ou=users,dc=example,dc=com');

        self::assertCount(
            4,
            $dn,
        );
        self::assertSame(
            'ou=users,dc=example,dc=com',
            (string) $dn->getParent(),
        );
    }

    public function test_parsing_and_descendancy_agree_on_an_escaped_backslash_boundary(): void
    {
        $dn = new Dn('cn=evil\\\\,ou=users,dc=example,dc=com');

        self::assertTrue($dn->isChildOf(new Dn('ou=users,dc=example,dc=com')));
        self::assertTrue($dn->isDescendantOf(new Dn('ou=users,dc=example,dc=com')));
    }

    public function test_is_descendant_of_returns_true_for_direct_child(): void
    {
        self::assertTrue(
            (new Dn('cn=alice,dc=example,dc=com'))->isDescendantOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_descendant_of_returns_true_for_grandchild(): void
    {
        self::assertTrue(
            (new Dn('cn=alice,ou=people,dc=example,dc=com'))->isDescendantOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_descendant_of_returns_true_for_identical_dn(): void
    {
        self::assertTrue(
            (new Dn('dc=example,dc=com'))->isDescendantOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_descendant_of_is_case_insensitive(): void
    {
        self::assertTrue(
            (new Dn('cn=alice,dc=example,dc=com'))->isDescendantOf(new Dn('DC=EXAMPLE,DC=COM')),
        );
    }

    public function test_is_descendant_of_returns_false_for_unrelated_dn(): void
    {
        self::assertFalse(
            (new Dn('cn=alice,dc=other,dc=org'))->isDescendantOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_is_descendant_of_returns_false_for_parent_dn(): void
    {
        self::assertFalse(
            (new Dn('dc=example,dc=com'))->isDescendantOf(new Dn('cn=alice,dc=example,dc=com')),
        );
    }

    public function test_is_descendant_of_empty_base_matches_any_non_empty_dn(): void
    {
        self::assertTrue(
            (new Dn('dc=com'))->isDescendantOf(new Dn('')),
        );
        self::assertTrue(
            (new Dn('cn=alice,dc=example,dc=com'))->isDescendantOf(new Dn('')),
        );
    }

    public function test_is_descendant_of_empty_dn_against_empty_base_is_false(): void
    {
        self::assertFalse(
            (new Dn(''))->isDescendantOf(new Dn('')),
        );
    }

    public function test_is_descendant_of_rejects_string_suffix_collision_from_escaped_comma(): void
    {
        // The entry parent is "dc=example,dc=com". A naive str_ends_with against
        // ",John,dc=example,dc=com" would be true and let this entry slip into
        // a subtree search whose base is "John,dc=example,dc=com".
        $entry = new Dn('cn=Doe\,John,dc=example,dc=com');

        self::assertFalse(
            $entry->isDescendantOf(new Dn('John,dc=example,dc=com')),
        );
        self::assertTrue(
            $entry->isDescendantOf(new Dn('dc=example,dc=com')),
        );
    }

    public function test_get_parent_walks_canonical_DNs_including_escaped_commas_to_null(): void
    {
        $parents = [];
        $dn = Dn::fromCanonical('cn=doe\,john,ou=people,dc=example,dc=com')->getParent();

        while ($dn !== null) {
            $parents[] = $dn->toString();
            $dn = $dn->getParent();
        }

        self::assertSame(
            [
                'ou=people,dc=example,dc=com',
                'dc=example,dc=com',
                'dc=com',
            ],
            $parents,
        );
    }

    public function test_get_parent_returns_null_for_an_empty_canonical_dn(): void
    {
        self::assertNull(Dn::fromCanonical('')->getParent());
    }

    /**
     * @param Closure(): Dn $make
     */
    #[DataProvider('normalizedDnProvider')]
    public function test_a_normalized_dn_is_freed_without_the_garbage_collector(Closure $make): void
    {
        $dn = $make();
        $normalized = $dn->normalize();
        $references = [
            WeakReference::create($dn),
            WeakReference::create($normalized),
        ];

        unset(
            $dn,
            $normalized,
        );

        self::assertSame(
            [null, null],
            array_map(
                static fn(WeakReference $reference): ?object => $reference->get(),
                $references,
            ),
        );
    }

    /**
     * @return array<string, array{Closure(): Dn}>
     */
    public static function normalizedDnProvider(): array
    {
        return [
            'in canonical form already' => [static fn(): Dn => new Dn('cn=alice,dc=example,dc=com')],
            'in another form' => [static fn(): Dn => new Dn('CN=Alice, DC=Example,DC=Com')],
            'malformed and in lowercase' => [static fn(): Dn => new Dn('malformed')],
            'malformed and in uppercase' => [static fn(): Dn => new Dn('MALFORMED')],
            'made from a canonical string' => [static fn(): Dn => Dn::fromCanonical('cn=alice,dc=example,dc=com')],
            'stored in canonical form' => [static fn(): Dn => Dn::fromStored(
                'cn=alice,dc=example,dc=com',
                'cn=alice,dc=example,dc=com',
            )],
            'the parent of a normalized one' => [static function (): Dn {
                $child = new Dn('CN=Alice,dc=example,dc=com');
                $child->normalize();

                return $child->getParent() ?? self::fail('The DN has no parent.');
            }],
        ];
    }

    public function test_get_parent_reuses_canonical_parent_after_normalize(): void
    {
        $mixed = new Dn('CN=Alice,ou=people,dc=example,dc=com');
        $mixed->normalize();
        $parent = $mixed->getParent();

        self::assertNotNull($parent);
        self::assertSame(
            'ou=people,dc=example,dc=com',
            $parent->toString(),
        );
        self::assertSame(
            $parent,
            $parent->normalize(),
        );
    }

    public function test_get_parent_preserves_display_casing_and_canonical_parent_after_normalize(): void
    {
        $upper = new Dn('CN=Alice,OU=People,DC=Example,DC=Com');
        $upper->normalize();
        $parent = $upper->getParent();

        self::assertNotNull($parent);
        self::assertSame(
            'OU=People,DC=Example,DC=Com',
            $parent->toString(),
        );
        self::assertSame(
            'ou=people,dc=example,dc=com',
            $parent->normalizedString(),
        );
    }

    #[DataProvider('fromStoredParentProvider')]
    public function test_get_parent_handles_from_stored_DNs(
        string $dn,
        string $canonical,
        string $expectedDisplay,
        string $expectedCanonical,
    ): void {
        $parent = Dn::fromStored(
            $dn,
            $canonical,
        )->getParent();

        self::assertNotNull($parent);
        self::assertSame(
            $expectedDisplay,
            $parent->toString(),
        );
        self::assertSame(
            $expectedCanonical,
            $parent->normalizedString(),
        );
    }

    /**
     * @return iterable<string, array{string, string, string, string}>
     */
    public static function fromStoredParentProvider(): iterable
    {
        yield 'stored form matches canonical' => [
            'cn=alice,dc=example,dc=com',
            'cn=alice,dc=example,dc=com',
            'dc=example,dc=com',
            'dc=example,dc=com',
        ];
        yield 'stored form differs from canonical' => [
            'CN=Alice,DC=Example,DC=Com',
            'cn=alice,dc=example,dc=com',
            'DC=Example,DC=Com',
            'dc=example,dc=com',
        ];
    }

    public function test_get_parent_still_rejects_a_malformed_lowercase_dn_after_normalize(): void
    {
        $bad = new Dn('bad,dc=example,dc=com');
        $bad->normalize();

        $this->expectException(InvalidDnSyntaxException::class);

        $bad->getParent();
    }

    public function test_get_parent_rejects_a_malformed_uppercase_dn_after_normalize(): void
    {
        $bad = new Dn('BAD,DC=Example,DC=Com');
        $normalized = $bad->normalize();

        $this->expectException(InvalidDnSyntaxException::class);

        $normalized->getParent();
    }
}
