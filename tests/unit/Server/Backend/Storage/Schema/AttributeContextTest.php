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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Schema;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContext;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use PHPUnit\Framework\TestCase;

final class AttributeContextTest extends TestCase
{
    private Schema $schema;

    private AttributeContext $subject;

    protected function setUp(): void
    {
        $this->schema = SchemaResource::Core->load();
        $this->subject = new AttributeContext(
            $this->schema,
            new AttributeSyntaxResolver($this->schema),
            new UndefinedAttributeTypes(
                $this->schema,
                SchemaValidationMode::Lenient,
            ),
        );
    }

    public function test_an_ordering_on_a_description_with_options_orders_by_its_type(): void
    {
        self::assertTrue($this->subject->isIntegerOrdered('supportedLDAPVersion;x-tag'));
    }

    public function test_an_undefined_type_outside_strict_is_matched_by_octets_for_equality_only(): void
    {
        self::assertSame(
            [true, false],
            [
                $this->subject->matchesByOctets(Filters::equal(
                    'shoeSize',
                    '9',
                )),
                $this->subject->matchesByOctets(Filters::greaterThanOrEqual(
                    'shoeSize',
                    '9',
                )),
            ],
        );
    }

    public function test_a_value_matching_the_syntax_conforms(): void
    {
        self::assertTrue($this->subject->assertionValueConforms('supportedLDAPVersion', '3'));
    }

    public function test_a_value_the_syntax_rejects_does_not_conform(): void
    {
        self::assertFalse($this->subject->assertionValueConforms('supportedLDAPVersion', 'abc'));
    }

    public function test_a_type_declaring_a_substring_rule_has_one(): void
    {
        self::assertTrue($this->subject->hasSubstringRule('cn'));
    }

    public function test_options_are_dropped_before_resolving_the_substring_rule(): void
    {
        self::assertTrue($this->subject->hasSubstringRule('cn;lang-en'));
    }

    public function test_a_type_declaring_no_substring_rule_has_none(): void
    {
        self::assertFalse($this->subject->hasSubstringRule('supportedLDAPVersion'));
    }

    public function test_has_subordinates_is_answerable_in_sql_despite_being_derived(): void
    {
        self::assertSame(
            AttributeFilterSupport::Exact,
            $this->subject->filterSupport('hasSubordinates'),
        );
    }

    public function test_a_derived_attribute_with_no_stored_rows_needs_the_evaluator(): void
    {
        self::assertSame(
            AttributeFilterSupport::NeedsEvaluator,
            $this->subject->filterSupport('entryDN'),
        );
    }

    public function test_the_password_policy_in_effect_can_never_match(): void
    {
        self::assertSame(
            AttributeFilterSupport::NeverMatches,
            $this->subject->filterSupport('pwdPolicySubentry'),
        );
    }

    public function test_a_type_the_schema_does_not_define_can_never_match(): void
    {
        self::assertSame(
            AttributeFilterSupport::NeverMatches,
            $this->subject->filterSupport('shoeSize'),
        );
    }

    public function test_a_type_with_stored_subtypes_is_answerable_in_sql(): void
    {
        self::assertSame(
            AttributeFilterSupport::Exact,
            $this->subject->filterSupport('name'),
        );
    }

    public function test_a_supertype_with_a_derived_subtype_needs_the_evaluator(): void
    {
        $schema = clone $this->schema;
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.1',
            names: ['customSuper'],
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.1.20',
            names: ['entryDN'],
            superTypeOid: 'customSuper',
        ));
        $subject = new AttributeContext(
            $schema,
            new AttributeSyntaxResolver($schema),
            new UndefinedAttributeTypes(
                $schema,
                SchemaValidationMode::Lenient,
            ),
        );

        self::assertSame(
            AttributeFilterSupport::NeedsEvaluator,
            $subject->filterSupport('customSuper'),
        );
    }

    public function test_subtype_primary_names_returns_empty_for_a_leaf_attribute(): void
    {
        self::assertSame(
            [],
            $this->subject->subtypePrimaryNames('cn'),
        );
    }

    public function test_subtype_primary_names_lists_a_supertype_and_its_descendants(): void
    {
        self::assertSame(
            [
                'postaladdress',
                'registeredaddress',
            ],
            $this->subject->subtypePrimaryNames('postalAddress'),
        );
    }

    public function test_a_type_without_subtypes_is_answerable_in_sql(): void
    {
        self::assertSame(
            AttributeFilterSupport::Exact,
            $this->subject->filterSupport('cn'),
        );
    }

    public function test_options_are_dropped_before_resolving_filter_support(): void
    {
        self::assertSame(
            AttributeFilterSupport::Exact,
            $this->subject->filterSupport('cn;lang-en'),
        );
    }

    public function test_an_integer_ordered_type_is_reported_as_such(): void
    {
        self::assertTrue($this->subject->isIntegerOrdered('supportedLDAPVersion'));
    }

    public function test_a_string_ordered_type_is_not_integer_ordered(): void
    {
        self::assertFalse($this->subject->isIntegerOrdered('cn'));
    }

    public function test_a_type_ordered_by_the_integer_equality_rule_sorts_numerically(): void
    {
        $this->schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.2',
            names: ['customRank'],
            equalityOid: MatchingRuleOid::OID_INTEGER_MATCH,
            orderingOid: MatchingRuleOid::OID_INTEGER_MATCH,
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));

        self::assertTrue($this->subject->sortsNumerically(
            'customRank',
            null,
        ));
    }

    public function test_an_unresolved_type_has_no_ordering_answer(): void
    {
        self::assertNull($this->subject->isIntegerOrdered('shoeSize'));
    }

    public function test_a_case_insensitively_matched_type_is_reported_as_such(): void
    {
        self::assertTrue($this->subject->isCaseInsensitive('cn'));
    }

    public function test_a_case_sensitively_matched_type_is_reported_as_such(): void
    {
        self::assertFalse($this->subject->isCaseInsensitive('createTimestamp'));
    }

    public function test_an_unresolved_type_has_no_case_answer(): void
    {
        self::assertNull($this->subject->isCaseInsensitive('shoeSize'));
    }

    public function test_has_integer_syntax_identifies_integer_and_non_integer_types(): void
    {
        self::assertTrue($this->subject->hasIntegerSyntax('supportedLDAPVersion'));
        self::assertTrue($this->subject->hasIntegerSyntax('supportedLDAPVersion;x-tag'));
        self::assertFalse($this->subject->hasIntegerSyntax('cn'));
    }
}
