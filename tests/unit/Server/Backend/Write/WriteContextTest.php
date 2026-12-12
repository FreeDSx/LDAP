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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Write\BulkLoadOptions;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\TestCase;

final class WriteContextTest extends TestCase
{
    public function test_a_context_given_no_mode_is_a_client_write(): void
    {
        $context = new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );

        self::assertFalse($context->isSystem());
        self::assertFalse($context->keepsModifyMetadata());
        self::assertFalse($context->isBookkeeping());
        self::assertNull($context->bulkLoadOptions());
    }

    public function test_a_system_context_stamps_the_modify_metadata(): void
    {
        $context = WriteContext::system(
            new SystemToken(),
            new ControlBag(),
        );

        self::assertTrue($context->isSystem());
        self::assertFalse($context->keepsModifyMetadata());
        self::assertFalse($context->isBookkeeping());
    }

    public function test_a_bookkeeping_context_keeps_the_modify_metadata(): void
    {
        $context = WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        );

        self::assertTrue($context->isSystem());
        self::assertTrue($context->keepsModifyMetadata());
        self::assertTrue($context->isBookkeeping());
    }

    public function test_a_bulk_load_context_carries_its_options(): void
    {
        $options = new BulkLoadOptions();
        $context = WriteContext::bulkLoad(
            new SystemToken(),
            new ControlBag(),
            $options,
        );

        self::assertTrue($context->isSystem());
        self::assertFalse($context->isBookkeeping());
        self::assertSame(
            $options,
            $context->bulkLoadOptions(),
        );
    }

    public function test_a_write_after_a_bind_by_username_is_made_as_the_entry_it_resolved_to(): void
    {
        $context = new WriteContext(
            new BindToken(
                AuthzId::fromDn(new Dn('cn=alice,dc=foo,dc=bar')),
                'alice',
            ),
            new ControlBag(),
        );

        self::assertSame(
            'cn=alice,dc=foo,dc=bar',
            $context->getBoundDn(),
        );
    }

    public function test_a_write_after_an_unauthenticated_bind_is_anonymous_whatever_name_it_gave(): void
    {
        $context = new WriteContext(
            new AnonToken('cn=alice,dc=foo,dc=bar'),
            new ControlBag(),
        );

        self::assertNull($context->getBoundDn());
    }

    public function test_a_write_by_an_identity_without_a_dn_is_made_as_no_one(): void
    {
        $context = new WriteContext(
            BindToken::fromUsername('alice'),
            new ControlBag(),
        );

        self::assertNull($context->getBoundDn());
    }

    public function test_a_system_write_is_made_as_the_system_identity(): void
    {
        $context = WriteContext::system(
            new SystemToken(),
            new ControlBag(),
        );

        self::assertSame(
            SystemToken::IDENTITY,
            $context->getBoundDn(),
        );
    }

    public function test_a_context_without_its_control_evaluator_keeps_its_mode(): void
    {
        $context = WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        )->withoutControlEvaluator();

        self::assertTrue($context->isSystem());
        self::assertTrue($context->keepsModifyMetadata());
        self::assertNull($context->controlEvaluator());
    }

    public function test_a_context_given_no_update_capture_captures_nothing(): void
    {
        $context = new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );

        self::assertNull($context->updateCapture());
    }

    public function test_a_context_with_an_update_capture_keeps_its_mode(): void
    {
        $capture = new EntryUpdateCapture('description');
        $context = WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        )->withUpdateCapture($capture);

        self::assertSame(
            $capture,
            $context->updateCapture(),
        );
        self::assertTrue($context->isSystem());
        self::assertTrue($context->keepsModifyMetadata());
    }

    public function test_a_context_without_its_control_evaluator_keeps_its_update_capture(): void
    {
        $capture = new EntryUpdateCapture('description');
        $context = WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        )->withUpdateCapture($capture)->withoutControlEvaluator();

        self::assertSame(
            $capture,
            $context->updateCapture(),
        );
    }
}
