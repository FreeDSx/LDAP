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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\OwnParentCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class OwnParentCheckTest extends TestCase
{
    private const PARENTS_OF_EACH_OTHER = [
        "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeOne' SUP acmeTwo )",
        "( 1.3.6.1.4.1.99999.20.4 NAME 'acmeTwo' SUP acmeOne )",
    ];

    private OwnParentCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new OwnParentCheck();
    }

    /**
     * @param list<string> $attributeTypes
     * @param list<string> $objectClasses
     */
    #[DataProvider('parentsOfEachOtherProvider')]
    public function test_it_refuses_parents_of_each_other_among(
        array $attributeTypes,
        array $objectClasses,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The definition of "acmeOne" is its own parent.');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            $attributeTypes,
            $objectClasses,
        )));
    }

    /**
     * @return iterable<string, array{list<string>, list<string>}>
     */
    public static function parentsOfEachOtherProvider(): iterable
    {
        yield 'attributes' => [
            self::PARENTS_OF_EACH_OTHER,
            [],
        ];
        yield 'object classes' => [
            [],
            self::PARENTS_OF_EACH_OTHER,
        ];
    }
}
