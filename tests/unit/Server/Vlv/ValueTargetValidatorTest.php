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
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Vlv\ValueTarget;
use FreeDSx\Ldap\Server\Vlv\ValueTargetValidator;
use FreeDSx\Ldap\Server\Vlv\VlvRefusedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ValueTargetValidatorTest extends TestCase
{
    use ServerContainerTrait;

    private ValueTargetValidator $subject;

    protected function setUp(): void
    {
        $this->subject = $this->fromContainer(ValueTargetValidator::class);
    }

    #[DataProvider('validTargets')]
    public function testItAcceptsAValueTheOrderingRuleCanCompare(
        SortKey $primaryKey,
        string $assertion,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid(new ValueTarget(
            $assertion,
            $primaryKey,
            false,
        ));
    }

    /**
     * @return iterable<string, array{SortKey, string}>
     */
    public static function validTargets(): iterable
    {
        yield 'a value of the attribute syntax' => [
            SortKey::ascending('cn'),
            'Mango',
        ];
        yield 'a value of the named rule syntax that the attribute syntax refuses' => [
            SortKey::ascending(
                'mail',
                'caseIgnoreOrderingMatch',
            ),
            'École',
        ];
        yield 'an integer for an integer ordering rule' => [
            SortKey::ascending(
                'cn',
                'integerOrderingMatch',
            ),
            '-42',
        ];
    }

    #[DataProvider('invalidTargets')]
    public function testItRefusesAValueTheOrderingRuleCannotCompare(
        SortKey $primaryKey,
        string $assertion,
    ): void {
        try {
            $this->subject->assertValid(new ValueTarget(
                $assertion,
                $primaryKey,
                false,
            ));
            self::fail('The target value should have been refused.');
        } catch (VlvRefusedException $e) {
            $vlvResponse = $e->controls()->get(Control::OID_VLV_RESPONSE);

            self::assertSame(
                [ResultCode::VIRTUAL_LIST_VIEW_ERROR, ResultCode::INAPPROPRIATE_MATCHING],
                [
                    $e->getCode(),
                    $vlvResponse instanceof VlvResponseControl ? $vlvResponse->getResult() : null,
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{SortKey, string}>
     */
    public static function invalidTargets(): iterable
    {
        yield 'a value outside the attribute syntax' => [
            SortKey::ascending('cn'),
            '',
        ];
        yield 'a value outside the syntax of an attribute with no ordering rule' => [
            SortKey::ascending('mail'),
            'École',
        ];
        yield 'a non-integer for an integer ordering rule named by OID' => [
            SortKey::ascending(
                'cn',
                '2.5.13.15',
            ),
            'Mango',
        ];
    }
}
