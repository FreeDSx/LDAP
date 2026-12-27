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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccessScopeTest extends TestCase
{
    private const OID = '1.2.840.113556.1.4.805';

    /**
     * @param list<AccessRight> $rights
     * @param list<AccessTarget> $targets
     * @param list<string> $attributes
     * @param list<string> $oids
     */
    #[DataProvider('acceptedProvider')]
    public function test_it_holds_parts_that_apply_to_every_right(
        array $rights,
        array $targets,
        array $attributes,
        array $oids,
    ): void {
        $subject = new AccessScope(
            $rights,
            $targets,
            $attributes,
            $oids,
        );

        self::assertSame(
            [$rights, $targets, $attributes, $oids],
            [$subject->rights, $subject->targets, $subject->attributes, $subject->oids],
        );
    }

    /**
     * @return iterable<string, array{list<AccessRight>, list<AccessTarget>, list<string>, list<string>}>
     */
    public static function acceptedProvider(): iterable
    {
        $everyEntry = [AccessTarget::everyEntry()];

        yield 'rights taking no attributes' => [
            [AccessRight::Search, AccessRight::Delete],
            $everyEntry,
            [],
            [],
        ];
        yield 'every attribute beside a right taking none' => [
            [AccessRight::Search, AccessRight::Modify],
            $everyEntry,
            ['*'],
            [],
        ];
        yield 'an attribute by its OID' => [
            [AccessRight::Read],
            $everyEntry,
            ['2.5.4.3'],
            [],
        ];
        yield 'filtering' => [
            [AccessRight::Filter],
            [],
            ['*', 'mail'],
            [],
        ];
        yield 'both moves' => [
            [AccessRight::MoveIn, AccessRight::MoveOut],
            $everyEntry,
            [],
            [],
        ];
        yield 'a control' => [
            [AccessRight::Control],
            $everyEntry,
            [],
            [self::OID],
        ];
        yield 'an extended operation' => [
            [AccessRight::Extended],
            [],
            [],
            [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
        ];
    }

    /**
     * @param list<AccessRight> $rights
     * @param list<string> $attributes
     * @param list<string> $oids
     */
    #[DataProvider('refusedProvider')]
    public function test_a_part_that_is_missing_or_does_not_apply_to_every_right_is_refused(
        array $rights,
        bool $hasTarget,
        array $attributes = [],
        array $oids = [],
    ): void {
        $this->expectException(InvalidArgumentException::class);

        new AccessScope(
            $rights,
            $hasTarget ? [AccessTarget::everyEntry()] : [],
            $attributes,
            $oids,
        );
    }

    /**
     * @return iterable<string, array{0: list<AccessRight>, 1: bool, 2?: list<string>, 3?: list<string>}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'no right' => [
            [],
            true,
        ];
        yield 'no target' => [
            [AccessRight::Search],
            false,
        ];
        yield 'a target on filtering' => [
            [AccessRight::Filter],
            true,
            ['mail'],
        ];
        yield 'no attributes' => [
            [AccessRight::Modify],
            true,
        ];
        yield 'named attributes beside a right taking none' => [
            [AccessRight::Search, AccessRight::Read],
            true,
            ['mail'],
        ];
        yield 'every attribute with no right taking any' => [
            [AccessRight::Search],
            true,
            ['*'],
        ];
        yield 'every confidential attribute' => [
            [AccessRight::ReadConfidential],
            false,
            ['*'],
        ];
        yield 'an attribute with an option' => [
            [AccessRight::Read],
            true,
            ['cn;lang-en'],
        ];
        yield 'the operational attributes' => [
            [AccessRight::Read],
            true,
            ['+'],
        ];
        yield 'the attributes of a class' => [
            [AccessRight::Read],
            true,
            ['@person'],
        ];
        yield 'a move beside another right' => [
            [AccessRight::MoveIn, AccessRight::Rename],
            true,
        ];
        yield 'a control beside another right' => [
            [AccessRight::Control, AccessRight::Search],
            true,
            [],
            [self::OID],
        ];
        yield 'a control without its OID' => [
            [AccessRight::Control],
            true,
        ];
        yield 'an OID on a right taking none' => [
            [AccessRight::Search],
            true,
            [],
            [self::OID],
        ];
        yield 'an extended operation by name' => [
            [AccessRight::Extended],
            false,
            [],
            ['whoami'],
        ];
        yield 'a control the server never asks the rules about' => [
            [AccessRight::Control],
            true,
            [],
            [Control::OID_PAGING],
        ];
        yield 'an extended operation the server never asks the rules about' => [
            [AccessRight::Extended],
            false,
            [],
            [ExtendedRequest::OID_WHOAMI],
        ];
    }

    public function test_the_attributes_named_leave_out_the_word_for_every_one(): void
    {
        $subject = new AccessScope(
            [AccessRight::Filter],
            attributes: ['*', 'mail'],
        );

        self::assertTrue($subject->coversEveryAttribute());
        self::assertSame(
            ['mail'],
            $subject->namedAttributes(),
        );
    }
}
