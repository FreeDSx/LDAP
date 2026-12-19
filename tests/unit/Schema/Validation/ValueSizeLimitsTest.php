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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Validation;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ValueSizeLimitsTest extends TestCase
{
    #[DataProvider('limitProvider')]
    public function test_it_gives_the_limit_of_each_description(
        ?string $description,
        int $limit,
    ): void {
        $subject = new ValueSizeLimits(
            (new Schema())
                ->addAttributeType(new AttributeType(
                    '1.30',
                    ['gadgetPlain'],
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                ))
                ->addAttributeType(new AttributeType(
                    '1.31',
                    ['gadgetLooser', 'gadgetAlias'],
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                    extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['20']],
                ))
                ->addAttributeType(new AttributeType(
                    '1.32',
                    ['gadgetUnbounded'],
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                    extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['0']],
                )),
            10,
        );

        self::assertSame(
            $limit,
            $subject->of($description),
        );
    }

    /**
     * @return iterable<string, array{string|null, int}>
     */
    public static function limitProvider(): iterable
    {
        yield 'a type declaring no cap takes the default' => [
            'gadgetPlain',
            10,
        ];
        yield 'a type declaring its own cap' => [
            'gadgetLooser',
            20,
        ];
        yield 'a type named by an alias in another case with options' => [
            'GADGETALIAS;lang-en',
            20,
        ];
        yield 'a type named by its OID' => [
            '1.31',
            20,
        ];
        yield 'a type declaring no limit' => [
            'gadgetUnbounded',
            0,
        ];
        yield 'a type the schema does not define takes the default' => [
            'gadgetUnknown',
            10,
        ];
        yield 'no description takes the default' => [
            null,
            10,
        ];
    }
}
