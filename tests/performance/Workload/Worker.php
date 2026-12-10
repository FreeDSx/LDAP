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

namespace Tests\Performance\FreeDSx\Ldap\Workload;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsCollector;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationSet;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\PreparedOperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SubstitutingOperationInterface;
use Throwable;

/**
 * Generates load from a single forked client process against the server.
 */
final readonly class Worker
{
    public function __construct(
        private WorkloadMix $mix,
        private OperationSet $operations,
        private Connector $connector,
        private StatsCollector $stats,
        private ?int $opsCap,
    ) {}

    /**
     * Drive the workload until the deadline (or ops cap), recording every outcome that lands past the warmup mark.
     */
    public function run(
        LdapClient $client,
        float $recordStart,
        ?float $deadline,
    ): void {
        $this->stats->startRecordingAt($recordStart);
        $iterations = 0;

        while ($this->shouldContinue($deadline, $iterations)) {
            $this->runOne($client);
            $iterations++;
        }
    }

    public function disconnect(LdapClient $client): void
    {
        $this->operations->close();
        $this->connector->disconnect($client);
    }

    private function shouldContinue(
        ?float $deadline,
        int $iterations,
    ): bool {
        if ($deadline !== null && microtime(true) >= $deadline) {
            return false;
        }

        if ($this->opsCap !== null && $iterations >= $this->opsCap) {
            return false;
        }

        return true;
    }

    private function runOne(LdapClient $client): void
    {
        $op = $this->mix->pick();
        $operation = $this->resolve($op);

        try {
            $this->prepare(
                $operation,
                $client,
            );
        } catch (Throwable $e) {
            $this->recordError(
                $op,
                $e,
            );

            return;
        }

        $this->time(
            $op,
            $operation,
            $client,
        );
    }

    private function time(
        string $op,
        OperationInterface $operation,
        LdapClient $client,
    ): void {
        $start = hrtime(true);

        try {
            $entries = $operation->run($client);
            $this->stats->recordSuccess(
                $op,
                hrtime(true) - $start,
                $entries,
            );
        } catch (OperationException $e) {
            if ($e->getCode() === ResultCode::SIZE_LIMIT_EXCEEDED) {
                $this->stats->recordSuccess(
                    $op,
                    hrtime(true) - $start,
                );

                return;
            }

            $this->recordError(
                $op,
                $e,
            );
        } catch (Throwable $e) {
            $this->recordError(
                $op,
                $e,
            );
        }
    }

    /**
     * The op to run for a draw, recording when another op runs in the drawn one's place.
     */
    private function resolve(string $op): OperationInterface
    {
        $operation = $this->operations->get($op);

        if (!$operation instanceof SubstitutingOperationInterface) {
            return $operation;
        }

        $effective = $operation->effectiveName();

        if ($effective === $op) {
            return $operation;
        }

        $this->stats->recordSubstitution(
            $op,
            $effective,
        );

        return $this->operations->get($effective);
    }

    private function prepare(
        OperationInterface $operation,
        LdapClient $client,
    ): void {
        if ($operation instanceof PreparedOperationInterface) {
            $operation->prepare($client);
        }
    }

    private function recordError(
        string $op,
        Throwable $e,
    ): void {
        $this->stats->recordError(
            $op,
            self::errorLabel($e),
        );
    }

    /**
     * The exception class, with the LDAP result code when the server answered with one.
     */
    private static function errorLabel(Throwable $e): string
    {
        if (!$e instanceof OperationException) {
            return $e::class;
        }

        return sprintf(
            '%s (%d)',
            $e::class,
            $e->getCode(),
        );
    }
}
