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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\AttributeUsageCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class AttributeUsageCheckTest extends TestCase
{
    private AttributeUsageCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new AttributeUsageCheck();
    }

    #[DataProvider('forbiddenProvider')]
    public function test_it_refuses(
        string $properties,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [self::attribute($properties)],
        )));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function forbiddenProvider(): iterable
    {
        yield 'a user attribute that users may not modify' => [
            'NO-USER-MODIFICATION',
            'The attribute "acmeSize" is NO-USER-MODIFICATION and needs an operational USAGE.',
        ];
        yield 'an operational attribute that is collective' => [
            'COLLECTIVE USAGE directoryOperation',
            'The attribute "acmeSize" is COLLECTIVE and cannot have an operational USAGE.',
        ];
    }

    #[DataProvider('allowedProvider')]
    public function test_it_allows(string $properties): void
    {
        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [self::attribute($properties)],
        )));

        $this->expectNotToPerformAssertions();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function allowedProvider(): iterable
    {
        yield 'an operational attribute that users may not modify' => ['NO-USER-MODIFICATION USAGE dSAOperation'];
        yield 'a user attribute that is collective' => ['COLLECTIVE'];
    }

    private static function attribute(string $properties): string
    {
        return "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSize' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 {$properties} )";
    }
}
