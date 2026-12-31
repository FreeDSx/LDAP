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
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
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

    public function test_a_set_that_names_its_matching_rules_sorts_and_filters_by_them(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(SchemaSetFixture::entry(
            'acme',
            [
                "( 1.3.6.1.4.1.99999.20.5 NAME 'acmeSize' EQUALITY integerMatch ORDERING integerOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )",
                "( 1.3.6.1.4.1.99999.20.6 NAME 'acmeKind' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
            ],
        )));
        $this->waitForReload();
        foreach (['100', '9', '10'] as $size) {
            $this->addResultOf(self::sized($size));
        }
        $user = $this->openConnection('cn=user,dc=foo,dc=bar');

        $sizes = [];
        $sorted = $user->search(
            Operations::search(Filters::present('acmeSize'))->base('dc=foo,dc=bar'),
            Controls::sort('acmeSize'),
        );
        foreach ($sorted as $entry) {
            $sizes[] = $entry->get('acmeSize')?->firstValue();
        }
        $notOfAnUnknownKind = $user->search(
            Operations::search(Filters::not(Filters::equal(
                'acmeKind',
                'noSuchName',
            )))->base('dc=foo,dc=bar'),
        );

        self::assertSame(
            [
                ['9', '10', '100'],
                0,
            ],
            [
                $sizes,
                $notOfAnUnknownKind->count(),
            ],
        );
    }

    public function test_a_connection_that_switches_repeats_no_warning_about_the_configuration(): void
    {
        $alreadyOpen = $this->openConnection(self::ADMIN_DN);
        $this->addSet(SchemaSetFixture::entry('acme'));
        $addResult = self::addResultOnceSwitched(
            $alreadyOpen,
            self::widget(),
        );
        $output = $this->changeSetting(
            SchemaSetFixture::dn('acme'),
            'description',
            'Colors',
        );

        self::assertSame(
            [
                ResultCode::SUCCESS,
                1,
            ],
            [
                $addResult,
                substr_count(
                    $output,
                    ServerEvent::CleartextBindsAllowed->messageTemplate(),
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

    private static function sized(string $size): Entry
    {
        return Entry::fromArray(
            "cn=size-$size,dc=foo,dc=bar",
            [
                'objectClass' => [
                    'device',
                    'extensibleObject',
                ],
                'acmeSize' => $size,
            ],
        );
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
