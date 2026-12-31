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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSetChecks;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class SchemaSetChecksTest extends TestCase
{
    private SchemaSetChecks $subject;

    protected function setUp(): void
    {
        $this->subject = SchemaSetFixture::checks();
    }

    public function test_definitions_of_its_own_are_accepted(): void
    {
        $checked = SchemaSetFixture::checked(
            SchemaSetFixture::set(
                'acme',
                [SchemaSetFixture::COLOR],
                ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST cn MAY acmeColor )"],
            ),
            SchemaSetFixture::set('same color'),
        );

        $this->subject->assertNew($checked);
        $this->subject->assertUsable($checked);

        $this->expectNotToPerformAssertions();
    }

    #[DataProvider('refusedWhenNewProvider')]
    public function test_a_new_set_is_refused_for(
        SchemaSet $set,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->assertNew(SchemaSetFixture::checked($set));
    }

    /**
     * @return iterable<string, array{SchemaSet, string}>
     */
    public static function refusedWhenNewProvider(): iterable
    {
        yield 'a malformed OID' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.03 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"),
            'is not a valid one',
        ];
        yield 'a shipped name' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"),
            'cannot be defined again',
        ];
        yield 'a reserved name' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'freeDSxColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"),
            'is reserved for the server',
        ];
        yield 'a matching rule of its own' => [
            new SchemaSet(
                'acme',
                FixedSchemaSource::withMatchingRules([new MatchingRule(
                    '1.3.6.1.4.1.99999.20.3',
                    ['acmeMatch'],
                    SyntaxOid::OID_DIRECTORY_STRING,
                    new CaseExactComparator(),
                )])->load(),
            ),
            'cannot be added',
        ];
        yield 'a restricted parent' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSecret' SUP userPassword )"),
            'cannot be a subtype of',
        ];
        yield 'another usage than its parent' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeName' SUP name USAGE directoryOperation )"),
            'must have the same usage',
        ];
        yield 'the reverse of a restricted attribute' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeHolders' SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION USAGE dSAOperation X-LINKED-BY 'freeDSxPasswordPolicy' )"),
            'cannot be the reverse of',
        ];
        yield 'a usage its properties do not allow' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSize' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 NO-USER-MODIFICATION )"),
            'needs an operational USAGE',
        ];
        yield 'a parent of a kind it cannot have' => [
            self::objectClass("( 1.3.6.1.4.1.99999.20.9 NAME 'acmeExtra' SUP person AUXILIARY )"),
            'cannot be a subclass of',
        ];
    }

    #[DataProvider('unusableProvider')]
    public function test_any_set_is_refused_for(
        SchemaSet $set,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->assertUsable(SchemaSetFixture::checked(
            $set,
            SchemaSetFixture::set('earlier'),
        ));
    }

    /**
     * @return iterable<string, array{SchemaSet, string}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'a name of an earlier set' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"),
            'is used by two different definitions',
        ];
        yield 'a reference to nothing' => [
            self::objectClass("( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST acmeSize )"),
            'acmeSize',
        ];
        yield 'an attribute without a syntax' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSize' )"),
            'needs a SUP or a SYNTAX',
        ];
        yield 'a malformed object class name' => [
            self::objectClass("( 1.3.6.1.4.1.99999.20.3 NAME 'acme widget' SUP top STRUCTURAL )"),
            'has a name that is not a valid one',
        ];
        yield 'a definition that is its own parent' => [
            self::attribute("( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSize' SUP acmeSize )"),
            'is its own parent',
        ];
    }

    private static function attribute(string $definition): SchemaSet
    {
        return SchemaSetFixture::set(
            'acme',
            [$definition],
        );
    }

    private static function objectClass(string $definition): SchemaSet
    {
        return SchemaSetFixture::set(
            'acme',
            [],
            [$definition],
        );
    }
}
