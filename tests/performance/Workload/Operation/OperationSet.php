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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

use LogicException;

/**
 * One worker's ops by name, with the shared state they were built over.
 */
final readonly class OperationSet
{
    /**
     * @param array<string, OperationInterface> $operations
     */
    public function __construct(
        private array $operations,
        private OperationContext $context,
    ) {}

    public function get(string $name): OperationInterface
    {
        return $this->operations[$name] ?? throw new LogicException("Unknown load-test op: {$name}");
    }

    /**
     * Closes the connections the ops and their shared state hold open across runs.
     */
    public function close(): void
    {
        foreach ($this->operations as $operation) {
            if ($operation instanceof ClosableOperationInterface) {
                $operation->close();
            }
        }

        $this->context->close();
    }
}
