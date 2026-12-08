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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\AssertionPreconditions;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\UndefinedCause;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class AssertionPreconditionsTest extends TestCase
{
    use ServerContainerTrait;

    private AssertionPreconditions $subject;

    private AssertionPreconditions $lenient;

    protected function setUp(): void
    {
        $schema = $this->fromContainer(ServerOptions::class)->getSchema();

        $this->subject = new AssertionPreconditions(
            $schema,
            new AttributeSyntaxResolver($schema),
            new UndefinedAttributeTypes(
                $schema,
                SchemaValidationMode::Strict,
            ),
        );
        $this->lenient = new AssertionPreconditions(
            $schema,
            new AttributeSyntaxResolver($schema),
            new UndefinedAttributeTypes(
                $schema,
                SchemaValidationMode::Lenient,
            ),
        );
    }

    #[DataProvider('undefinedTypeItemProvider')]
    public function test_an_undefined_type_is_recognized_outside_strict_only_for_presence_and_equality(
        FilterAttributeInterface $filter,
        bool $expected,
    ): void {
        self::assertSame(
            [false, $expected],
            [
                $this->subject->attributeIsRecognized($filter),
                $this->lenient->attributeIsRecognized($filter),
            ],
        );
    }

    public static function undefinedTypeItemProvider(): Generator
    {
        yield 'presence' => [
            Filters::present('shoeSize'),
            true,
        ];
        yield 'equality' => [
            Filters::equal(
                'shoeSize',
                '9',
            ),
            true,
        ];
        yield 'approximate' => [
            Filters::approximate(
                'shoeSize',
                '9',
            ),
            true,
        ];
        yield 'an extensible match naming no rule' => [
            Filters::extensible(
                'shoeSize',
                '9',
                null,
            ),
            true,
        ];
        yield 'an extensible match naming a rule' => [
            Filters::extensible(
                'shoeSize',
                '9',
                MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            ),
            false,
        ];
        yield 'substring' => [
            Filters::startsWith(
                'shoeSize',
                '9',
            ),
            false,
        ];
        yield 'ordering' => [
            Filters::greaterThanOrEqual(
                'shoeSize',
                '9',
            ),
            false,
        ];
        yield 'a malformed description' => [
            Filters::present('shoe_size'),
            false,
        ];
    }

    #[DataProvider('recognitionProvider')]
    public function test_only_a_description_the_schema_defines_is_recognized(
        FilterAttributeInterface $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->attributeIsRecognized($filter),
        );
    }

    public static function recognitionProvider(): Generator
    {
        yield 'a defined type' => [
            Filters::equal(
                'cn',
                'Alice',
            ),
            true,
        ];
        yield 'a defined type with options' => [
            Filters::equal(
                'cn;lang-en',
                'Alice',
            ),
            true,
        ];
        yield 'a derived attribute named by its oid' => [
            Filters::present('1.3.6.1.1.20'),
            true,
        ];
        yield 'an extensible match naming no type' => [
            Filters::extensible(
                null,
                'Alice',
                null,
            ),
            true,
        ];
        yield 'an undefined type' => [
            Filters::present('shoeSize'),
            false,
        ];
        yield 'a malformed description' => [
            Filters::present('cn;'),
            false,
        ];
    }

    #[DataProvider('equalityAssertionProvider')]
    public function test_an_equality_assertion_is_valid_only_when_its_value_conforms_and_names_a_known_descriptor(
        AttributeValueAssertionInterface $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->assertionIsValid($filter),
        );
    }

    public static function equalityAssertionProvider(): Generator
    {
        yield 'a conforming value' => [
            Filters::equal(
                'uidNumber',
                '100',
            ),
            true,
        ];
        yield 'a value the syntax rejects' => [
            Filters::equal(
                'uidNumber',
                'abc',
            ),
            false,
        ];
        yield 'a known descriptor' => [
            Filters::equal(
                'objectClass',
                'person',
            ),
            true,
        ];
        yield 'an unknown descriptor' => [
            Filters::equal(
                'objectClass',
                'bogusClass',
            ),
            false,
        ];
        yield 'a numeric oid the schema does not define' => [
            Filters::equal(
                'objectClass',
                '1.2.3.4',
            ),
            true,
        ];
    }

    #[DataProvider('orderedAssertionProvider')]
    public function test_an_ordered_assertion_is_valid_only_when_its_value_conforms_to_the_syntax(
        AttributeValueAssertionInterface $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->assertionSyntaxIsValid($filter),
        );
    }

    public static function orderedAssertionProvider(): Generator
    {
        yield 'a conforming value' => [
            Filters::greaterThanOrEqual(
                'uidNumber',
                '100',
            ),
            true,
        ];
        yield 'a value the syntax rejects' => [
            Filters::lessThanOrEqual(
                'uidNumber',
                'abc',
            ),
            false,
        ];
    }

    #[DataProvider('extensibleAssertionProvider')]
    public function test_an_extensible_assertion_is_valid_only_when_its_value_conforms_to_the_rule_syntax(
        MatchingRuleFilter $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->ruleAssertionIsValid($filter),
        );
    }

    public static function extensibleAssertionProvider(): Generator
    {
        yield 'a value conforming to the rule' => [
            Filters::extensible(
                'uidNumber',
                '100',
                MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            ),
            true,
        ];
        yield 'a value the rule rejects' => [
            Filters::extensible(
                'uidNumber',
                'abc',
                MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            ),
            false,
        ];
        yield 'no rule and a value the type rejects' => [
            Filters::extensible(
                'uidNumber',
                '+100',
                null,
            ),
            false,
        ];
        yield 'no rule and an unknown descriptor' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                null,
            ),
            false,
        ];
        yield 'objectIdentifierMatch by oid and an unknown descriptor' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH,
            ),
            false,
        ];
        yield 'objectIdentifierMatch by name and an unknown descriptor' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                'objectIdentifierMatch',
            ),
            false,
        ];
        yield 'objectIdentifierMatch by oid and a numeric oid the schema does not define' => [
            Filters::extensible(
                'objectClass',
                '1.2.3.4.5',
                MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH,
            ),
            true,
        ];
        yield 'objectIdentifierMatch by name and a known descriptor' => [
            Filters::extensible(
                'objectClass',
                'person',
                'objectIdentifierMatch',
            ),
            true,
        ];
        yield 'no rule and no type' => [
            Filters::extensible(
                null,
                'anything',
                null,
            ),
            true,
        ];
    }

    #[DataProvider('undefinedCauseProvider')]
    public function test_the_undefined_cause_is_answered_without_an_entry(
        FilterInterface $filter,
        ?UndefinedCause $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->undefinedCause($filter),
        );
    }

    public static function undefinedCauseProvider(): Generator
    {
        yield 'an undefined type' => [
            Filters::equal(
                'shoeSize',
                '9',
            ),
            UndefinedCause::UnrecognizedAttributeType,
        ];
        yield 'a malformed description' => [
            Filters::present('cn;'),
            UndefinedCause::UnrecognizedAttributeType,
        ];
        yield 'a value the syntax rejects' => [
            Filters::equal(
                'uidNumber',
                'abc',
            ),
            UndefinedCause::InvalidAssertionValue,
        ];
        yield 'a valid assertion' => [
            Filters::equal(
                'cn',
                'Alice',
            ),
            null,
        ];
        yield 'a presence on a defined type' => [
            Filters::present('cn'),
            null,
        ];
        yield 'a composite' => [
            Filters::and(Filters::equal(
                'shoeSize',
                '9',
            )),
            null,
        ];
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidated(
            SchemaResource::Core,
            SchemaResource::Nis,
        );
    }
}
