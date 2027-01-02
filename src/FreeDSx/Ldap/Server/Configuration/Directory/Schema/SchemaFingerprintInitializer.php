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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryInitializer;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;

/**
 * Stores the configured schema sets on a first start, and corrects a fingerprint that is not of the stored sets.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaFingerprintInitializer implements DirectoryInitializerInterface
{
    /**
     * @param ?InitialEntryInitializer $sets null on a server that gets its sets from another
     */
    public function __construct(
        private SchemaFingerprintRecorder $recorder,
        private TransactionalWriteInterface $transaction,
        private ?InitialEntryInitializer $sets,
    ) {}

    public function initialize(): void
    {
        $isYetToStore = $this->sets?->isYetToStore() ?? false;

        // An ordinary start must not wait for the writes of another server.
        if (!$isYetToStore && $this->recorder->isRecorded()) {
            $this->storeSets();

            return;
        }

        $this->transaction->atomic(function (): void {
            $this->recorder->recordAfter($this->storeSets(...));
        });
    }

    private function storeSets(): void
    {
        $this->sets?->initialize();
    }
}
