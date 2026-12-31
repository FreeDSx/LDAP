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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ServerMatchingRulesCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class ServerMatchingRulesCheckTest extends TestCase
{
    private ServerMatchingRulesCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new ServerMatchingRulesCheck();
    }

    #[DataProvider('matchingRuleProvider')]
    public function test_it_refuses(string $oid): void
    {
        $set = new SchemaSet(
            'acme',
            FixedSchemaSource::withMatchingRules([new MatchingRule(
                $oid,
                ['acmeMatch'],
                SyntaxOid::OID_DIRECTORY_STRING,
                new CaseExactComparator(),
            )])->load(),
        );

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The matching rule "acmeMatch" cannot be added');

        $this->subject->check(SchemaSetFixture::checked($set));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function matchingRuleProvider(): iterable
    {
        yield 'an unknown rule' => ['1.3.6.1.4.1.99999.20.3'];
        yield 'a shipped rule that compares another way' => [MatchingRuleOid::OID_CASE_IGNORE_MATCH];
    }
}
