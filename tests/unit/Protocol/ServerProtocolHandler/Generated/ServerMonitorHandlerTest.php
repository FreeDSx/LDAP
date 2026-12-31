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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated;

use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\GeneratedEntryResponder;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerMonitorHandler;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationStartedObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Exception\MetricsSnapshotException;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ServerMonitorHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private TokenInterface&MockObject $mockToken;

    private StoredMetricsRecorder $metrics;

    private ServerMonitorHandler $subject;

    protected function setUp(): void
    {
        $this->mockToken = $this->createMock(TokenInterface::class);
        $this->metrics = new StoredMetricsRecorder();

        $this->subject = new ServerMonitorHandler(
            options: TestServerOptions::defaults(),
            snapshots: $this->metrics,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(),
        );
    }

    public function test_it_serves_the_cn_monitor_entry(): void
    {
        $stream = $this->subject->handleRequest(
            $this->makeMessage(),
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();
        $entry = $result->getEntry();

        self::assertSame(
            'cn=monitor',
            $entry->getDn()->toString(),
        );
        self::assertTrue($entry->get('objectClass')?->has('extensibleObject') ?? false);
        self::assertEquals(
            new LdapMessageResponse(
                1,
                new SearchResultDone(ResultCode::SUCCESS),
            ),
            $messages[1],
        );
    }

    public function test_an_unreadable_snapshot_omits_the_counters_instead_of_reporting_zeroes(): void
    {
        $snapshots = $this->createMock(MetricsSnapshotProvider::class);
        $snapshots->method('snapshot')
            ->willThrowException(new MetricsSnapshotException('No snapshot.'));

        $entry = $this->handleAndCaptureEntry(new ServerMonitorHandler(
            options: TestServerOptions::defaults(),
            snapshots: $snapshots,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(),
        ));

        self::assertNull($entry->get('connectionsTotal'));
        self::assertNull($entry->get('operationsCompleted'));
        self::assertNull($entry->get('trafficBytesSent'));
    }

    public function test_an_unreadable_snapshot_still_serves_what_the_server_knows_about_itself(): void
    {
        $snapshots = $this->createMock(MetricsSnapshotProvider::class);
        $snapshots->method('snapshot')
            ->willThrowException(new MetricsSnapshotException('No snapshot.'));

        $entry = $this->handleAndCaptureEntry(new ServerMonitorHandler(
            options: TestServerOptions::defaults(),
            snapshots: $snapshots,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(),
        ));

        self::assertSame(
            'cn=monitor',
            $entry->getDn()->toString(),
        );
        self::assertTrue($entry->get('objectClass')?->has('extensibleObject') ?? false);
        self::assertNotNull($entry->get('serverRunner'));
    }

    public function test_it_reports_the_live_connection_gauges(): void
    {
        $this->metrics->record(ConnectionObservation::Opened);
        $this->metrics->record(ConnectionObservation::Opened);
        $this->metrics->record(ConnectionObservation::Closed);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['1'],
            $entry->get('connectionsActive')?->getValues(),
        );
        self::assertSame(
            ['2'],
            $entry->get('connectionsTotal')?->getValues(),
        );
    }

    public function test_it_reports_operation_totals_and_a_per_type_breakdown(): void
    {
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            false,
            0.1,
            ResultCode::NO_SUCH_OBJECT,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2'],
            $entry->get('operationsCompleted')?->getValues(),
        );
        self::assertSame(
            ['1'],
            $entry->get('operationsFailed')?->getValues(),
        );
        self::assertSame(
            ['search=2'],
            $entry->get('operationsByType')?->getValues(),
        );
    }

    public function test_it_reports_a_result_code_breakdown(): void
    {
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->metrics->record(new OperationObservation(
            OperationType::Add,
            false,
            0.1,
            ResultCode::NO_SUCH_OBJECT,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertEqualsCanonicalizing(
            [
                ResultCode::SUCCESS . '=1',
                ResultCode::NO_SUCH_OBJECT . '=1',
            ],
            $entry->get('operationsByResultCode')?->getValues(),
        );
    }

    public function test_it_reports_bind_method_and_search_scope_breakdowns(): void
    {
        $this->metrics->record(new OperationObservation(
            OperationType::Bind,
            true,
            0.1,
            ResultCode::SUCCESS,
            bindMethod: 'anonymous',
        ));
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
            searchScope: 'sub',
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['anonymous=1'],
            $entry->get('bindsByMethod')?->getValues(),
        );
        self::assertSame(
            ['sub=1'],
            $entry->get('searchesByScope')?->getValues(),
        );
    }

    public function test_it_reports_the_average_latency_per_type_in_milliseconds(): void
    {
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->metrics->record(new OperationObservation(
            OperationType::Search,
            true,
            0.3,
            ResultCode::SUCCESS,
        ));

        $entry = $this->handleAndCaptureEntry();

        // (0.1 + 0.3) / 2 = 0.2s = 200ms
        self::assertSame(
            ['search=200'],
            $entry->get('operationsAvgLatencyMsByType')?->getValues(),
        );
    }

    public function test_it_reports_the_server_host(): void
    {
        $host = gethostname();

        if ($host === false) {
            self::markTestSkipped('gethostname() is unavailable on this system.');
        }

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            [$host],
            $entry->get('serverHost')?->getValues(),
        );
    }

    public function test_it_reports_the_process_model_it_runs_under(): void
    {
        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['pcntl'],
            $entry->get('serverRunner')?->getValues(),
        );
    }

    public function test_it_reports_the_process_model_under_swoole_whether_pooled_or_not(): void
    {
        $subject = new ServerMonitorHandler(
            options: TestServerOptions::defaults()
                ->setRunnerConfig(RunnerConfig::forSwoole(4)),
            snapshots: $this->metrics,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(),
        );

        self::assertSame(
            ['swoole'],
            $this->handleAndCaptureEntry($subject)->get('serverRunner')?->getValues(),
        );
    }

    public function test_it_reports_the_configured_connection_limit(): void
    {
        self::assertSame(
            ['1024'],
            $this->handleAndCaptureEntry()->get('connectionsMax')?->getValues(),
        );
    }

    public function test_it_reports_the_connection_limit_the_servers_memory_lowers(): void
    {
        $subject = new ServerMonitorHandler(
            options: TestServerOptions::defaults(),
            snapshots: $this->metrics,
            responder: $this->responder(),
            capacity: self::capacity(2_147_483_648),
            ceiling: new ConnectionCeiling(),
        );

        self::assertSame(
            ['115'],
            $this->handleAndCaptureEntry($subject)->get('connectionsMax')?->getValues(),
        );
    }

    public function test_it_reports_the_most_connections_the_processes_can_serve(): void
    {
        $subject = new ServerMonitorHandler(
            options: TestServerOptions::defaults(),
            snapshots: $this->metrics,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(watchableStreams: 1024),
        );

        self::assertSame(
            ['960'],
            $this->handleAndCaptureEntry($subject)->get('connectionsMax')?->getValues(),
        );
    }

    public function test_it_omits_the_start_time_when_unknown(): void
    {
        $entry = $this->handleAndCaptureEntry();

        self::assertNull($entry->get('serverStartTime'));
        self::assertNull($entry->get('serverUptimeSeconds'));
    }

    public function test_it_reports_connections_closed_by_an_oversized_request(): void
    {
        $this->metrics->record(ConnectionObservation::RequestSizeExceeded);
        $this->metrics->record(ConnectionObservation::RequestSizeExceeded);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2'],
            $entry->get('connectionsRequestSizeExceeded')?->getValues(),
        );
    }

    public function test_it_reports_connections_closed_because_a_request_took_too_long_to_arrive(): void
    {
        $this->metrics->record(ConnectionObservation::ReadTimeout);
        $this->metrics->record(ConnectionObservation::ReadTimeout);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2'],
            $entry->get('connectionsReadTimeouts')?->getValues(),
        );
    }

    public function test_it_reports_connections_closed_by_a_protocol_error(): void
    {
        $this->metrics->record(ConnectionObservation::ProtocolError);
        $this->metrics->record(ConnectionObservation::ProtocolError);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2'],
            $entry->get('connectionsProtocolErrors')?->getValues(),
        );
    }

    public function test_it_reports_journal_retention_sweep_outcomes(): void
    {
        $this->metrics->record(JournalObservation::PruneSucceeded);
        $this->metrics->record(JournalObservation::PruneFailed);
        $this->metrics->record(JournalObservation::PruneFailed);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['1'],
            $entry->get('journalPruneSuccesses')?->getValues(),
        );
        self::assertSame(
            ['2'],
            $entry->get('journalPruneFailures')?->getValues(),
        );
    }

    public function test_it_reports_the_replicas_sync_state(): void
    {
        $this->metrics->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            1_700_000_000,
            1_700_000_060,
            3,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['retrying'],
            $entry->get('replicaState')?->getValues(),
        );
        self::assertSame(
            ['20231114221320Z'],
            $entry->get('replicaLastSuccessTime')?->getValues(),
        );
        self::assertSame(
            ['20231114221420Z'],
            $entry->get('replicaLastFailureTime')?->getValues(),
        );
        self::assertSame(
            ['3'],
            $entry->get('replicaConsecutiveFailures')?->getValues(),
        );
    }

    public function test_it_omits_the_times_a_replica_has_not_reached_yet(): void
    {
        $this->metrics->record(new ReplicaMetrics(ReplicaState::Connecting));

        $entry = $this->handleAndCaptureEntry();

        self::assertNull($entry->get('replicaLastSuccessTime'));
        self::assertNull($entry->get('replicaLastFailureTime'));
        self::assertSame(
            ['0'],
            $entry->get('replicaConsecutiveFailures')?->getValues(),
        );
    }

    public function test_it_omits_the_replica_attributes_when_the_server_is_not_a_replica(): void
    {
        $entry = $this->handleAndCaptureEntry();

        self::assertNull($entry->get('replicaState'));
        self::assertNull($entry->get('replicaConsecutiveFailures'));
        self::assertNull($entry->get('sharedSyncState'));
    }

    public function test_it_reports_the_shared_configuration_sync_apart_from_the_data_sync(): void
    {
        $this->metrics->record(new ReplicaMetrics(ReplicaState::Persisting));
        $this->metrics->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            1_700_000_000,
            1_700_000_060,
            2,
            ReplicaSession::Shared,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            [
                ['persisting'],
                ['retrying'],
                ['20231114221320Z'],
                ['20231114221420Z'],
                ['2'],
            ],
            [
                $entry->get('replicaState')?->getValues(),
                $entry->get('sharedSyncState')?->getValues(),
                $entry->get('sharedSyncLastSuccessTime')?->getValues(),
                $entry->get('sharedSyncLastFailureTime')?->getValues(),
                $entry->get('sharedSyncConsecutiveFailures')?->getValues(),
            ],
        );
    }

    public function test_it_reports_each_long_lived_tasks_state_and_failures_by_name(): void
    {
        $this->metrics->record(new TaskObservation(
            'replica-sync',
            TaskState::Failed,
            1_700_000_000,
        ));
        $this->metrics->record(new TaskObservation(
            'password-policy-forward',
            TaskState::Running,
            1_700_000_000,
            isRestart: true,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertEqualsCanonicalizing(
            [
                'replica-sync=failed',
                'password-policy-forward=running',
            ],
            $entry->get('taskStateByName')?->getValues(),
        );
        self::assertEqualsCanonicalizing(
            [
                'replica-sync=1',
                'password-policy-forward=0',
            ],
            $entry->get('taskFailuresByName')?->getValues(),
        );
        self::assertEqualsCanonicalizing(
            [
                'replica-sync=0',
                'password-policy-forward=1',
            ],
            $entry->get('taskRestartsByName')?->getValues(),
        );
        self::assertSame(
            ['replica-sync=20231114221320Z'],
            $entry->get('taskLastFailureTimeByName')?->getValues(),
        );
    }

    public function test_it_omits_the_task_attributes_when_no_long_lived_task_runs(): void
    {
        $entry = $this->handleAndCaptureEntry();

        self::assertNull($entry->get('taskStateByName'));
        self::assertNull($entry->get('taskFailuresByName'));
        self::assertNull($entry->get('taskRestartsByName'));
        self::assertNull($entry->get('taskLastFailureTimeByName'));
    }

    public function test_it_reports_connections_closed_by_a_lost_dependency(): void
    {
        $this->metrics->record(ConnectionObservation::Unavailable);
        $this->metrics->record(ConnectionObservation::Unavailable);

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2'],
            $entry->get('connectionsUnavailable')?->getValues(),
        );
    }

    public function test_it_reports_traffic_totals(): void
    {
        $this->metrics->record(new TrafficObservation(
            bytesSent: 2048,
            bytesReceived: 256,
            entriesReturned: 7,
        ));

        $entry = $this->handleAndCaptureEntry();

        self::assertSame(
            ['2048'],
            $entry->get('trafficBytesSent')?->getValues(),
        );
        self::assertSame(
            ['256'],
            $entry->get('trafficBytesReceived')?->getValues(),
        );
        self::assertSame(
            ['7'],
            $entry->get('trafficEntriesReturned')?->getValues(),
        );
    }

    public function test_it_omits_in_flight_operations_under_the_forking_runner(): void
    {
        $this->metrics->record(new OperationStartedObservation(OperationType::Search));

        $entry = $this->handleAndCaptureEntry();

        self::assertNull($entry->get('operationsInProgressByType'));
    }

    public function test_it_reports_in_flight_operations_under_a_coroutine_runner(): void
    {
        $this->metrics->record(new OperationStartedObservation(OperationType::Search));

        $subject = new ServerMonitorHandler(
            options: (TestServerOptions::defaults())->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
            snapshots: $this->metrics,
            responder: $this->responder(),
            capacity: self::capacity(),
            ceiling: new ConnectionCeiling(),
        );

        $entry = $this->handleAndCaptureEntry($subject);

        self::assertSame(
            ['search=1'],
            $entry->get('operationsInProgressByType')?->getValues(),
        );
    }

    /**
     * The metrics are not schema-defined, so they count as user attributes and a bare read still returns them.
     */
    public function test_it_narrows_the_entry_to_the_requested_attributes(): void
    {
        $stream = $this->subject->handleRequest(
            $this->makeMessage('connectionsActive'),
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();

        self::assertSame(
            ['connectionsActive'],
            array_keys($result->getEntry()->toArray()),
        );
    }

    private function makeMessage(string ...$selectors): LdapMessageRequest
    {
        return new LdapMessageRequest(
            1,
            (new SearchRequest(Filters::present('objectClass')))
                ->base('cn=monitor')
                ->useBaseScope()
                ->setAttributes(...$selectors),
        );
    }

    private function handleAndCaptureEntry(?ServerMonitorHandler $subject = null): Entry
    {
        $stream = ($subject ?? $this->subject)->handleRequest(
            $this->makeMessage(),
            $this->mockToken,
        );
        $messages = [...$stream->messages];

        /** @var SearchResultEntry $result */
        $result = $messages[0]->getResponse();

        return $result->getEntry();
    }

    private static function capacity(?int $serverMemory = null): ConnectionCapacity
    {
        $resources = new SystemResources(
            memoryLimit: new MemoryLimit(null),
            isCodeShared: false,
        );

        return new ConnectionCapacity(
            new ServerMemory(
                resources: $resources,
                bytes: $serverMemory,
                isProcessPerConnection: true,
            ),
            new RequestBudget(resources: $resources),
        );
    }

    private function responder(): GeneratedEntryResponder
    {
        return new GeneratedEntryResponder(
            new RuleBasedAccessControl(BuiltInRules::all()),
            $this->fromContainer(FilterEvaluatorInterface::class),
            $this->serverOptions()->getSchema(),
        );
    }
}
