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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function array_fill;
use function substr_count;

use const SIGHUP;

#[Group('runner-twin-pcntl')]
final class SchemaSetsPcntlTest extends SchemaSetsTestCase
{
    use PcntlRunnerTrait;

    public function test_writes_refused_after_a_failed_reload_cause_no_further_ones(): void
    {
        $flagFile = FlagFile::create('invalid');

        try {
            $this->startServer(
                '--log',
                '--reload-flag-file=' . $flagFile->path,
            );
            $refused = [
                $this->addResultUnderAnotherSchema(),
                $this->addResultUnderAnotherSchema(),
                $this->addResultUnderAnotherSchema(),
            ];
            $flagFile->write('reloaded');
            $this->sendServerSignal(SIGHUP);
            $output = $this->waitForReload();
        } finally {
            $flagFile->remove();
        }

        self::assertSame(
            [
                array_fill(
                    start_index: 0,
                    count: 3,
                    value: ResultCode::UNAVAILABLE,
                ),
                1,
            ],
            [
                $refused,
                substr_count(
                    $output,
                    ServerEvent::ReloadFailed->messageTemplate(),
                ),
            ],
        );
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=pcntl',
            '--storage=sqlite',
        ];
    }

    private function addResultUnderAnotherSchema(): int
    {
        $this->storage()->recordSchemaFingerprint('another');

        return $this->addResultOf(Entry::fromArray(
            'cn=plain,dc=foo,dc=bar',
            [
                'objectClass' => 'device',
                'cn' => 'plain',
            ],
        ));
    }

    private function storage(): SchemaFingerprintStoreInterface
    {
        $config = PdoConfig::forSqlite(TestWorker::path('backend_storage.sqlite'));

        return Container::forServer(new ServerOptions(TestServerOptions::database($config)))
            ->get(SchemaFingerprintStoreInterface::class);
    }
}
