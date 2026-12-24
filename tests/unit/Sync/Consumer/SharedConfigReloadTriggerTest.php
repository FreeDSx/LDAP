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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Search\Result\EntryResult;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigReloadTrigger;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\RecordingReloadRequester;

final class SharedConfigReloadTriggerTest extends TestCase
{
    private const UUID = '7c9e6679-7425-40de-944b-e07fc1f90ae7';

    private ChangeApplierInterface&MockObject $applier;

    private RecordingReloadRequester $reloads;

    private SharedConfigReloadTrigger $subject;

    protected function setUp(): void
    {
        $this->applier = $this->createMock(ChangeApplierInterface::class);
        $this->reloads = new RecordingReloadRequester();
        $this->subject = new SharedConfigReloadTrigger(
            $this->applier,
            new ConfigSections([
                new SearchLimitsSection(),
                new PasswordSection(),
            ]),
            $this->reloads,
        );
    }

    public function test_a_persisted_change_to_a_section_is_applied_then_reloads(): void
    {
        $result = self::syncResult(
            SyncStateControl::STATE_MODIFY,
            ConfigDn::Limits->value,
        );
        $this->applier
            ->expects(self::once())
            ->method('apply')
            ->with($result);

        $this->subject->apply(
            $result,
            self::persistSession(),
        );

        self::assertSame(
            1,
            $this->reloads->requests,
        );
    }

    public function test_a_persisted_change_to_a_node_does_not_reload(): void
    {
        $this->subject->apply(
            self::syncResult(
                SyncStateControl::STATE_ADD,
                'cn=edge1,' . ConfigDn::Nodes->value,
            ),
            self::persistSession(),
        );

        self::assertSame(
            0,
            $this->reloads->requests,
        );
    }

    public function test_a_persisted_delete_reloads_whatever_it_removed(): void
    {
        $this->subject->apply(
            self::syncResult(
                SyncStateControl::STATE_DELETE,
                'cn=edge1,' . ConfigDn::Nodes->value,
            ),
            self::persistSession(),
        );
        $this->subject->applyIdSet(
            self::idSet(true),
            self::persistSession(),
        );

        self::assertSame(
            2,
            $this->reloads->requests,
        );
    }

    public function test_a_persisted_set_of_present_entries_does_not_reload(): void
    {
        $this->subject->applyIdSet(
            self::idSet(false),
            self::persistSession(),
        );

        self::assertSame(
            0,
            $this->reloads->requests,
        );
    }

    public function test_a_refresh_reloads_once_when_it_completes(): void
    {
        $this->subject->beginRefresh();
        $this->subject->apply(
            self::syncResult(
                SyncStateControl::STATE_ADD,
                ConfigDn::Limits->value,
            ),
            self::refreshSession(),
        );
        $this->subject->applyIdSet(
            self::idSet(true),
            self::refreshSession(),
        );
        $during = $this->reloads->requests;

        $this->subject->completeRefresh();

        self::assertSame(
            [
                0,
                1,
            ],
            [
                $during,
                $this->reloads->requests,
            ],
        );
    }

    public function test_a_refresh_that_changed_nothing_does_not_reload(): void
    {
        $this->subject->beginRefresh();
        $this->subject->apply(
            self::syncResult(
                SyncStateControl::STATE_ADD,
                'cn=edge1,' . ConfigDn::Nodes->value,
            ),
            self::refreshSession(),
        );
        $this->subject->completeRefresh();

        self::assertSame(
            0,
            $this->reloads->requests,
        );
    }

    public function test_a_refresh_that_swept_its_present_phase_reloads(): void
    {
        $this->subject->beginRefresh();
        $this->subject->reconcile();
        $this->subject->completeRefresh();

        self::assertSame(
            1,
            $this->reloads->requests,
        );
    }

    public function test_a_refresh_that_will_not_finish_does_not_reload(): void
    {
        $this->applier
            ->expects(self::once())
            ->method('linkHeldValues');

        $this->subject->linkHeldValues();

        self::assertSame(
            0,
            $this->reloads->requests,
        );
    }

    private static function syncResult(
        int $state,
        string $dn,
    ): SyncEntryResult {
        return new SyncEntryResult(new EntryResult(new LdapMessageResponse(
            1,
            new SearchResultEntry(new Entry($dn)),
            new SyncStateControl(
                $state,
                Uuid::toBinary(self::UUID),
            ),
        )));
    }

    private static function idSet(bool $deleted): SyncIdSetResult
    {
        return new SyncIdSetResult(new LdapMessageResponse(
            1,
            new SyncIdSet(
                [Uuid::toBinary(self::UUID)],
                $deleted,
            ),
        ));
    }

    private static function refreshSession(): Session
    {
        return new Session(
            Session::MODE_LISTEN,
            null,
        );
    }

    private static function persistSession(): Session
    {
        return self::refreshSession()->markRefreshComplete();
    }
}
