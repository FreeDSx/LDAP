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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Process\Process;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\RequestBudgetClientTrait;

use function str_contains;
use function str_repeat;

trait RequestBudgetTestsTrait
{
    use RawClientQueueTrait;
    use RequestBudgetClientTrait;

    public function testARequestTooLargeToHoldIsAnsweredAsAnAdministrativeLimitAndTheSessionContinues(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--max-held-request-size=80000'],
        );
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                2,
                self::searchHoldingManyElements(),
            ));
            $queue->sendMessage(new LdapMessageRequest(
                3,
                Operations::read('dc=foo,dc=bar'),
            ));

            self::assertSame(
                [
                    2 => ResultCode::ADMIN_LIMIT_EXCEEDED,
                    3 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    3,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testARequestDeclaringMoreThanTheProcessCouldEverHoldEndsTheSessionAtOnce(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--max-held-request-size=50000'],
        );
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::equal(
                    'cn',
                    str_repeat(
                        'x',
                        60_000,
                    ),
                ))->base('dc=foo,dc=bar'),
            ));
            $queue->getMessage();
            self::fail('The connection ended without a notice of disconnection.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertSame(
                [true, ResultCode::PROTOCOL_ERROR],
                [$e->isNoticeOfDisconnection(), $e->getCode()],
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * @return array<string, array{list<string>, string}>
     */
    public static function tooLittleMemoryProvider(): array
    {
        return [
            'a memory limit that cannot hold the largest request' => [
                [
                    '--memory-limit=64M',
                    '--max-request-size=60000000',
                ],
                'too little to hold a request of the largest size allowed',
            ],
            'a server memory limit below what the server uses' => [
                ['--server-memory-limit=2000000'],
                'The server memory limit leaves',
            ],
        ];
    }

    /**
     * @param list<string> $args
     */
    #[DataProvider('tooLittleMemoryProvider')]
    public function testAServerWithTooLittleMemoryRefusesToStart(
        array $args,
        string $reason,
    ): void {
        $this->assertStartIsRefused(
            $reason,
            args: $args,
        );
    }

    public function testAServerThatCannotKeepRequestsOutOfExceptionTracesRefusesToStart(): void
    {
        $this->assertStartIsRefused(
            'Set zend.exception_ignore_args to On in php.ini.',
            phpArgs: [
                // Code another server cached can crash PHP 8.3 when it calls a disabled function.
                '-dopcache.enable_cli=0',
                '-ddisable_functions=ini_set',
                '-dzend.exception_ignore_args=0',
            ],
        );
    }

    public function testAServerBelowTheRecommendedMemoryLimitStartsWithAWarning(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--memory-limit=96M',
            ],
        );

        self::assertStringContainsString(
            "reason='" . ConcurrencyLimitReason::MemoryBelowMinimum->value . "'",
            $output,
        );
    }

    /**
     * @param list<string> $args
     * @param list<string> $phpArgs
     */
    private function assertStartIsRefused(
        string $reason,
        array $args = [],
        array $phpArgs = [],
    ): void {
        $this->stopServer();
        $process = new Process([
            'php',
            '-dpcov.enabled=0',
            ...$phpArgs,
            $this->serverScript(),
            '--transport=tcp',
            '--log',
            ...$args,
            ...static::runnerArgs(),
        ]);
        $process->run();
        $output = $process->getOutput() . $process->getErrorOutput();

        self::assertSame(
            [false, true, true],
            [
                $process->isSuccessful(),
                str_contains(
                    $output,
                    ServerEvent::StartRefused->messageTemplate(),
                ),
                str_contains(
                    $output,
                    $reason,
                ),
            ],
        );
    }
}
