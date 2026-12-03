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

namespace Tests\Unit\FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Vlv\OffsetTarget;
use FreeDSx\Ldap\Server\Vlv\VlvRefusedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OffsetTargetTest extends TestCase
{
    #[DataProvider('positions')]
    public function testItFindsThePositionTheOffsetNames(
        int $offset,
        int $count,
        int $listSize,
        int $expected,
    ): void {
        self::assertSame(
            $expected,
            (new OffsetTarget(
                $offset,
                $count,
            ))->positionIn($listSize),
        );
    }

    public function testItRefusesAnOffsetPastTheEndWithTheSizeOfTheList(): void
    {
        try {
            (new OffsetTarget(
                9,
                0,
            ))->positionIn(8);
            self::fail('The offset past the end should have been refused.');
        } catch (VlvRefusedException $e) {
            $vlv = $e->controls()->get(Control::OID_VLV_RESPONSE);
            self::assertInstanceOf(
                VlvResponseControl::class,
                $vlv,
            );
            self::assertSame(
                [ResultCode::OFFSET_RANGE_ERROR, 8],
                [$vlv->getResult(), $vlv->getCount()],
            );
        }
    }

    public function testItRefusesAnOffsetPastTheFirstOfAnEmptyList(): void
    {
        $this->expectException(VlvRefusedException::class);

        (new OffsetTarget(
            2,
            0,
        ))->positionIn(0);
    }

    /**
     * @return iterable<string, array{int, int, int, int}>
     */
    public static function positions(): iterable
    {
        yield 'no content count takes the offset as given' => [
            5,
            0,
            8,
            5,
        ];
        yield 'an offset of 1 with any other count is the first entry' => [
            1,
            2,
            8,
            1,
        ];
        yield 'an offset and count of 1 is the last entry' => [
            1,
            1,
            8,
            8,
        ];
        yield 'the offset scales to the list size' => [
            50,
            100,
            8,
            4,
        ];
        yield 'a scaled position rounds to the nearest entry' => [
            3,
            16,
            8,
            2,
        ];
        yield 'a scaled position never falls before the first entry' => [
            2,
            100,
            8,
            1,
        ];
        yield 'an empty list has no position' => [
            1,
            0,
            0,
            0,
        ];
    }
}
