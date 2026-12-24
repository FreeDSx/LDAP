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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Withheld;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldFilterRewriter;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WithheldFilterRewriterTest extends TestCase
{
    /**
     * Defines handle, its subtype screenName, and the confidential secretHandle below that.
     */
    private const CONFIDENTIAL_DESCENDANT_SCHEMA = __DIR__ . '/../../../../resources/schema/acl-secret-code.ldif';

    private WithheldFilterRewriter $subject;

    private TokenInterface $token;

    protected function setUp(): void
    {
        $this->token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->subject = new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty()),
            SchemaResource::Core->load(),
        ));
    }

    public function test_an_assertion_on_a_withheld_attribute_collapses_to_absolute_false(): void
    {
        $rewritten = $this->rewrite(Filters::equal('userPassword', 'secret'));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_a_substring_assertion_on_a_withheld_attribute_collapses_to_absolute_false(): void
    {
        $rewritten = $this->rewrite(Filters::startsWith('userPassword', '{SHA}a'));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_a_presence_assertion_on_a_withheld_attribute_collapses_to_absolute_false(): void
    {
        $rewritten = $this->rewrite(Filters::present('userPassword'));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_a_conjunction_containing_a_withheld_assertion_collapses_to_absolute_false(): void
    {
        $rewritten = $this->rewrite(Filters::and(
            Filters::equal('cn', 'alice'),
            Filters::equal('userPassword', 'secret'),
        ));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_a_disjunction_drops_the_withheld_assertion_and_keeps_the_rest(): void
    {
        $rewritten = $this->rewrite(Filters::or(
            Filters::equal('cn', 'alice'),
            Filters::equal('userPassword', 'secret'),
        ));

        // The lone survivor is returned bare rather than wrapped in a one-branch disjunction.
        self::assertSame(
            '(cn=alice)',
            $rewritten->toString(),
        );
    }

    public function test_a_disjunction_keeping_more_than_one_branch_stays_a_disjunction(): void
    {
        $rewritten = $this->rewrite(Filters::or(
            Filters::equal('cn', 'alice'),
            Filters::equal('sn', 'smith'),
            Filters::equal('userPassword', 'secret'),
        ));

        self::assertSame(
            '(|(cn=alice)(sn=smith))',
            $rewritten->toString(),
        );
    }

    public function test_a_disjunction_of_only_withheld_assertions_collapses_to_absolute_false(): void
    {
        $rewritten = $this->rewrite(Filters::or(
            Filters::equal('userPassword', 'secret'),
            Filters::present('userPassword'),
        ));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_negating_a_withheld_assertion_matches_every_entry(): void
    {
        // Withheld reads as absent, so the negation holds for all entries rather than none.
        $rewritten = $this->rewrite(Filters::not(Filters::equal('userPassword', 'secret')));

        self::assertInstanceOf(
            AndFilter::class,
            $rewritten,
        );
        self::assertSame(
            [],
            $rewritten->get(),
        );
    }

    public function test_an_attribute_option_does_not_evade_the_rewrite(): void
    {
        $rewritten = $this->rewrite(Filters::equal('userPassword;binary', 'secret'));

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_an_assertion_on_a_filter_denied_attribute_collapses_to_absolute_false(): void
    {
        $subject = $this->rewriterDenyingFilterOn('telephoneNumber');

        $rewritten = $subject->rewrite(
            Filters::equal('telephoneNumber', '555-0100'),
            $this->token,
        );

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    /**
     * The shape a read deny alone leaves open, where a correct guess is distinguishable from a wrong one.
     */
    public function test_negating_a_filter_denied_assertion_matches_every_entry(): void
    {
        $subject = $this->rewriterDenyingFilterOn('telephoneNumber');

        $rewritten = $subject->rewrite(
            Filters::not(Filters::equal('telephoneNumber', '555-0100')),
            $this->token,
        );

        self::assertEquals(
            Filters::and(),
            $rewritten,
        );
    }

    public function test_a_filter_deny_covers_a_derived_attribute(): void
    {
        $subject = $this->rewriterDenyingFilterOn('hasSubordinates');

        $rewritten = $subject->rewrite(
            Filters::equal('hasSubordinates', 'TRUE'),
            $this->token,
        );

        self::assertTrue(Filters::isAbsoluteFalse($rewritten));
    }

    public function test_a_filter_deny_leaves_every_other_attribute_alone(): void
    {
        $subject = $this->rewriterDenyingFilterOn('telephoneNumber');
        $filter = Filters::equal('sn', 'Bob');

        self::assertSame(
            $filter,
            $subject->rewrite($filter, $this->token),
        );
    }

    #[DataProvider('supertypeAssertionProvider')]
    public function test_an_assertion_on_a_supertype_of_a_filter_denied_attribute_collapses_to_absolute_false(
        FilterInterface $filter,
    ): void {
        $subject = $this->rewriterDenyingFilterOn('sn');

        self::assertTrue(Filters::isAbsoluteFalse($subject->rewrite(
            $filter,
            $this->token,
        )));
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function supertypeAssertionProvider(): iterable
    {
        yield 'equality' => [Filters::equal(
            'name',
            'Smith',
        )];
        yield 'substring' => [Filters::startsWith(
            'name',
            'Smi',
        )];
        yield 'greater or equal' => [Filters::gte(
            'name',
            'Smith',
        )];
        yield 'less or equal' => [Filters::lte(
            'name',
            'Smith',
        )];
        yield 'approximate' => [Filters::approximate(
            'name',
            'Smith',
        )];
        yield 'presence' => [Filters::present('name')];
        yield 'extensible' => [Filters::extensible(
            'name',
            'Smith',
            'caseExactMatch',
        )];
        yield 'with an option' => [Filters::equal(
            'name;lang-en',
            'Smith',
        )];
        yield 'by oid' => [Filters::equal(
            '2.5.4.41',
            'Smith',
        )];
    }

    public function test_negating_an_assertion_on_a_supertype_of_a_filter_denied_attribute_matches_every_entry(): void
    {
        $subject = $this->rewriterDenyingFilterOn('sn');

        $rewritten = $subject->rewrite(
            Filters::not(Filters::equal(
                'name',
                'Smith',
            )),
            $this->token,
        );

        self::assertEquals(
            Filters::and(),
            $rewritten,
        );
    }

    public function test_a_supertype_whose_descendants_are_all_readable_keeps_its_assertion(): void
    {
        $subject = $this->rewriterDenyingFilterOn('sn');
        $kept = Filters::equal(
            'postalAddress',
            'Main St',
        );

        self::assertSame(
            $kept,
            $subject->rewrite(
                Filters::or(
                    $kept,
                    Filters::equal(
                        'sn',
                        'Smith',
                    ),
                ),
                $this->token,
            ),
        );
    }

    public function test_withholding_a_supertype_leaves_its_subtypes_filterable(): void
    {
        $subject = $this->rewriterDenyingFilterOn('name');
        $filter = Filters::equal(
            'cn',
            'alice',
        );

        self::assertSame(
            $filter,
            $subject->rewrite(
                $filter,
                $this->token,
            ),
        );
    }

    #[DataProvider('confidentialAncestorProvider')]
    public function test_an_assertion_on_an_ancestor_of_a_confidential_attribute_collapses_to_absolute_false(
        string $ancestor,
    ): void {
        $subject = new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty()),
            $this->schemaWithConfidentialDescendant(),
        ));

        self::assertTrue(Filters::isAbsoluteFalse($subject->rewrite(
            Filters::equal(
                $ancestor,
                'shadow',
            ),
            $this->token,
        )));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function confidentialAncestorProvider(): iterable
    {
        yield 'its parent' => ['screenName'];
        yield 'its grandparent' => ['handle'];
    }

    public function test_a_token_granted_the_confidential_descendant_keeps_the_ancestor_assertion(): void
    {
        $subject = new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty(
                confidential: [ConfidentialAccessRule::allowAny(Subject::authenticated())],
            )),
            $this->schemaWithConfidentialDescendant(),
        ));
        $filter = Filters::equal(
            'handle',
            'shadow',
        );

        self::assertSame(
            $filter,
            $subject->rewrite(
                $filter,
                $this->token,
            ),
        );
    }

    public function test_an_assertion_naming_no_attribute_is_refused_rather_than_passed_through(): void
    {
        self::expectExceptionObject(new OperationException(
            'An extensible match must name an attribute type.',
            ResultCode::INAPPROPRIATE_MATCHING,
        ));

        $this->rewrite(Filters::extensible(null, 'secret', 'caseIgnoreMatch'));
    }

    public function test_a_filter_touching_no_confidential_attribute_is_returned_unchanged(): void
    {
        $filter = Filters::and(
            Filters::equal('cn', 'alice'),
            Filters::present('objectClass'),
        );

        self::assertSame(
            $filter,
            $this->rewrite($filter),
        );
    }

    public function test_a_granted_token_keeps_the_filter_unchanged(): void
    {
        $subject = new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty(
                confidential: [ConfidentialAccessRule::allowAny(Subject::authenticated())],
            )),
            SchemaResource::Core->load(),
        ));
        $filter = Filters::equal('userPassword', 'secret');

        self::assertSame(
            $filter,
            $subject->rewrite($filter, $this->token),
        );
    }

    public function test_without_a_schema_nothing_is_treated_as_confidential(): void
    {
        $subject = new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty()),
        ));
        $filter = Filters::equal('userPassword', 'secret');

        self::assertSame(
            $filter,
            $subject->rewrite($filter, $this->token),
        );
    }

    private function rewrite(FilterInterface $filter): FilterInterface
    {
        return $this->subject->rewrite(
            $filter,
            $this->token,
        );
    }

    private function schemaWithConfidentialDescendant(): Schema
    {
        return SchemaResource::Core->load()->merge(
            (new LdifSchemaSource(self::CONFIDENTIAL_DESCENDANT_SCHEMA))->load(),
        );
    }

    private function rewriterDenyingFilterOn(string $attribute): WithheldFilterRewriter
    {
        return new WithheldFilterRewriter(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty(
                filters: [
                    FilterAccessRule::deny(
                        new AnySubjectMatcher(),
                        $attribute,
                    ),
                ],
            )),
            SchemaResource::Core->load(),
        ));
    }
}
