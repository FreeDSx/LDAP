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

namespace Tests\Integration\FreeDSx\Ldap\Configuration\Concern;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use Tests\Integration\FreeDSx\Ldap\Concern\ClientSessionTrait;

use function array_values;

/**
 * Changes what a running server stores of its configuration, and asks what it answers.
 */
trait ManagedServerTrait
{
    use ClientSessionTrait;

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    abstract protected function asManager(callable $work): mixed;

    abstract protected function waitForServerOutput(string $marker): string;

    /**
     * @return string What the server wrote while starting.
     */
    protected function startServer(string ...$extraArgs): string
    {
        return $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                ...array_values($extraArgs),
            ],
        );
    }

    /**
     * @return string What the server wrote up to adopting the change.
     */
    protected function changeSetting(
        string $dn,
        string $attribute,
        string $value,
    ): string {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            $dn,
            Change::replace(
                $attribute,
                $value,
            ),
        )));

        return $this->waitForReload();
    }

    protected function waitForReload(): string
    {
        return $this->waitForServerOutput('Server configuration reloaded');
    }

    protected function managerResult(
        RequestInterface $request,
        Control ...$controls,
    ): int {
        return self::resultOf(fn() => $this->asManager(
            static fn(LdapClient $manager) => $manager->sendAndReceive(
                $request,
                ...$controls,
            ),
        ));
    }

    /**
     * The result code the work is answered with, success when it throws nothing.
     *
     * @param callable(): mixed $work
     */
    protected static function resultOf(callable $work): int
    {
        try {
            $work();

            return ResultCode::SUCCESS;
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        }
    }

    /**
     * Repeats the work until its result differs from the one before a change.
     *
     * @template T
     *
     * @param callable(): T $decide
     * @param T $before
     *
     * @return T
     */
    protected static function resultOnceChanged(
        callable $decide,
        mixed $before,
    ): mixed {
        return self::pollFor(
            $decide,
            static fn(mixed $result): bool => $result !== $before,
        );
    }
}
