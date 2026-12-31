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

use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class SchemaFingerprintTest extends TestCase
{
    /**
     * @param list<SchemaSet> $sets
     */
    #[DataProvider('sameDefinitionsProvider')]
    public function test_the_same_definitions_have_one_fingerprint(array $sets): void
    {
        self::assertSame(
            SchemaFingerprint::of([
                SchemaSetFixture::set(
                    'acme',
                    [
                        SchemaSetFixture::COLOR,
                        SchemaSetFixture::BADGE,
                    ],
                ),
            ]),
            SchemaFingerprint::of($sets),
        );
    }

    /**
     * @return array<string, array{list<SchemaSet>}>
     */
    public static function sameDefinitionsProvider(): array
    {
        $colors = SchemaSetFixture::set('colors');
        $badges = SchemaSetFixture::set(
            'badges',
            [SchemaSetFixture::BADGE],
        );

        return [
            'in another order' => [
                [
                    SchemaSetFixture::set(
                        'acme',
                        [
                            SchemaSetFixture::BADGE,
                            SchemaSetFixture::COLOR,
                        ],
                    ),
                ],
            ],
            'split over two sets' => [
                [
                    $badges,
                    $colors,
                ],
            ],
            'one of them in two sets' => [
                [
                    $badges,
                    $colors,
                    SchemaSetFixture::set('more'),
                ],
            ],
        ];
    }

    /**
     * @param list<SchemaSet> $sets
     */
    #[DataProvider('otherDefinitionsProvider')]
    public function test_other_definitions_have_another_fingerprint(array $sets): void
    {
        self::assertNotSame(
            SchemaFingerprint::of([SchemaSetFixture::set('acme')]),
            SchemaFingerprint::of($sets),
        );
    }

    /**
     * @return array<string, array{list<SchemaSet>}>
     */
    public static function otherDefinitionsProvider(): array
    {
        return [
            'none' => [[]],
            'one more' => [
                [
                    SchemaSetFixture::set(
                        'acme',
                        [
                            SchemaSetFixture::COLOR,
                            SchemaSetFixture::BADGE,
                        ],
                    ),
                ],
            ],
            'the same attribute as a link' => [
                [
                    SchemaSetFixture::set(
                        'acme',
                        ["( 1.3.6.1.4.1.99999.20.1 NAME 'acmeColor' EQUALITY 2.5.13.1 SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 X-LINKED 'TRUE' )"],
                    ),
                ],
            ],
        ];
    }
}
