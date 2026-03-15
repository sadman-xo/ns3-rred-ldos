/*
 * RRED LDoS Attack Simulation for NS-3
 *
 * Replicates the experimental topology from:
 * C. Zhang et al., "RRED: Robust RED Algorithm to Counter Low-Rate
 * Denial-of-Service Attacks", IEEE Communications Letters, 2010.
 *
 * Topology (Fig. 5 in paper):
 *
 *   User1  ----\                          /---- Server
 *   User2  ----\\   10Mbps    5Mbps    10Mbps
 *     ...       R0 --------- R1 --------- Server
 *   User30 ----//   2ms       6ms       2ms
 *   Attacker1--/
 *     ...
 *   Attacker20-/
 *
 * TCP users send FTP (BulkSend) traffic with packet size 1000 bytes.
 * LDoS attackers send periodic UDP bursts with parameters (Ta, Tb, Rb).
 *
 * AQM algorithms compared: DropTail, RED, RRED, ARRED
 *
 * Output: TCP throughput data file for gnuplot visualization.
 */

#include "rred-queue-disc.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-helper.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/traffic-control-module.h"

#include <fstream>
#include <iomanip>
#include <iostream>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("RredLdosSimulation");

// Global variables for throughput tracking
static uint64_t g_totalTcpRx = 0;
static uint64_t g_lastTcpRx = 0;
static std::ofstream g_throughputFile;
static double g_samplingInterval = 0.5; // seconds

/**
 * Callback to track total received bytes from TCP sinks
 */
void
TcpRxCallback(Ptr<const Packet> packet, const Address& address)
{
    g_totalTcpRx += packet->GetSize();
}

/**
 * Periodically sample and write TCP throughput
 */
void
SampleThroughput()
{
    double now = Simulator::Now().GetSeconds();
    uint64_t rxDiff = g_totalTcpRx - g_lastTcpRx;
    double throughputMbps = (rxDiff * 8.0) / (g_samplingInterval * 1e6);
    g_lastTcpRx = g_totalTcpRx;

    g_throughputFile << std::fixed << std::setprecision(3) << now << "\t" << std::setprecision(4)
                     << throughputMbps << std::endl;

    Simulator::Schedule(Seconds(g_samplingInterval), &SampleThroughput);
}

int
main(int argc, char* argv[])
{
    // ========================================================================
    // Default simulation parameters (from the paper)
    // ========================================================================
    std::string aqmType = "RRED";       // DropTail, RED, RRED, ARRED
    uint32_t nTcpUsers = 30;            // Number of TCP users
    uint32_t nAttackers = 20;           // Number of LDoS attackers
    double attackPeriod = 1.0;          // Ta: LDoS attack period (seconds)
    double burstWidth = 0.2;            // Tb: LDoS burst width (seconds)
    std::string burstRate = "0.25Mbps"; // Rb: Attack burst rate
    uint32_t tcpPktSize = 1000;         // TCP packet size (bytes)
    uint32_t attackPktSize = 50;        // Attack packet size (bytes)
    uint32_t queueSize = 50;            // Queue size in packets (from paper)
    double simTime = 100.0;             // Simulation time (seconds)
    double attackStart = 10.0;          // When attack starts
    std::string outputFile = "";        // Output filename (auto-generated if empty)

    // RRED parameters (from paper)
    uint32_t bloomL = 2;
    uint32_t bloomN = 23;
    double tStar = 0.01; // 10ms

    CommandLine cmd(__FILE__);
    cmd.AddValue("aqmType", "AQM type: DropTail, RED, RRED, ARRED", aqmType);
    cmd.AddValue("nTcpUsers", "Number of TCP users (senders)", nTcpUsers);
    cmd.AddValue("nAttackers", "Number of LDoS attackers", nAttackers);
    cmd.AddValue("attackPeriod", "LDoS attack period Ta (seconds)", attackPeriod);
    cmd.AddValue("burstWidth", "LDoS burst width Tb (seconds)", burstWidth);
    cmd.AddValue("burstRate", "LDoS burst rate Rb (e.g., 0.25Mbps)", burstRate);
    cmd.AddValue("tcpPktSize", "TCP packet size in bytes", tcpPktSize);
    cmd.AddValue("attackPktSize", "Attack packet size in bytes", attackPktSize);
    cmd.AddValue("queueSize", "Bottleneck queue size in packets", queueSize);
    cmd.AddValue("simTime", "Simulation time in seconds", simTime);
    cmd.AddValue("attackStart", "Attack start time in seconds", attackStart);
    cmd.AddValue("outputFile", "Output file for throughput data", outputFile);
    cmd.AddValue("bloomL", "RRED Bloom filter levels", bloomL);
    cmd.AddValue("bloomN", "RRED Bloom filter bins per level", bloomN);
    cmd.AddValue("tStar", "RRED detection window T* in seconds", tStar);
    cmd.Parse(argc, argv);

    if (outputFile.empty())
    {
        outputFile = "rred-throughput-" + aqmType + "-Ta" + std::to_string(attackPeriod) + "-Tb" +
                     std::to_string(burstWidth) + ".dat";
    }

    std::cout << "===============================================" << std::endl;
    std::cout << "RRED LDoS Simulation" << std::endl;
    std::cout << "===============================================" << std::endl;
    std::cout << "AQM Type:       " << aqmType << std::endl;
    std::cout << "TCP Users:      " << nTcpUsers << std::endl;
    std::cout << "Attackers:      " << nAttackers << std::endl;
    std::cout << "Attack Period:  " << attackPeriod << "s" << std::endl;
    std::cout << "Burst Width:    " << burstWidth << "s" << std::endl;
    std::cout << "Burst Rate:     " << burstRate << std::endl;
    std::cout << "Queue Size:     " << queueSize << " packets" << std::endl;
    std::cout << "Sim Time:       " << simTime << "s" << std::endl;
    std::cout << "Output File:    " << outputFile << std::endl;
    std::cout << "===============================================" << std::endl;

    // ========================================================================
    // Setup TCP defaults
    // ========================================================================
    Config::SetDefault("ns3::TcpL4Protocol::SocketType", StringValue("ns3::TcpNewReno"));
    Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(tcpPktSize));

    // ========================================================================
    // Create Nodes
    // ========================================================================
    NodeContainer routers;
    routers.Create(2); // R0 and R1

    NodeContainer tcpSenders;
    tcpSenders.Create(nTcpUsers);

    NodeContainer attackers;
    attackers.Create(nAttackers);

    NodeContainer server;
    server.Create(1);

    // ========================================================================
    // Install Internet Stack
    // ========================================================================
    InternetStackHelper internet;
    internet.Install(routers);
    internet.Install(tcpSenders);
    internet.Install(attackers);
    internet.Install(server);

    // ========================================================================
    // Create Links
    // ========================================================================
    PointToPointHelper userLink;
    userLink.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    userLink.SetChannelAttribute("Delay", StringValue("2ms"));

    PointToPointHelper bottleneckLink;
    bottleneckLink.SetDeviceAttribute("DataRate", StringValue("5Mbps"));
    bottleneckLink.SetChannelAttribute("Delay", StringValue("6ms"));

    PointToPointHelper serverLink;
    serverLink.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    serverLink.SetChannelAttribute("Delay", StringValue("2ms"));

    // Connect TCP users to R0
    Ipv4AddressHelper ipv4;
    std::vector<NetDeviceContainer> userDevices;
    for (uint32_t i = 0; i < nTcpUsers; i++)
    {
        NetDeviceContainer dev = userLink.Install(tcpSenders.Get(i), routers.Get(0));
        userDevices.push_back(dev);
        std::ostringstream subnet;
        subnet << "10.1." << (i + 1) << ".0";
        ipv4.SetBase(subnet.str().c_str(), "255.255.255.0");
        ipv4.Assign(dev);
    }

    // Connect attackers to R0
    std::vector<NetDeviceContainer> attackerDevices;
    for (uint32_t i = 0; i < nAttackers; i++)
    {
        NetDeviceContainer dev = userLink.Install(attackers.Get(i), routers.Get(0));
        attackerDevices.push_back(dev);
        std::ostringstream subnet;
        subnet << "10.2." << (i + 1) << ".0";
        ipv4.SetBase(subnet.str().c_str(), "255.255.255.0");
        ipv4.Assign(dev);
    }

    // Connect R0 to R1 (bottleneck)
    NetDeviceContainer bottleneckDevices = bottleneckLink.Install(routers.Get(0), routers.Get(1));
    ipv4.SetBase("10.3.0.0", "255.255.255.0");
    Ipv4InterfaceContainer bottleneckInterfaces = ipv4.Assign(bottleneckDevices);

    // Connect R1 to Server
    NetDeviceContainer serverDevices = serverLink.Install(routers.Get(1), server.Get(0));
    ipv4.SetBase("10.4.0.0", "255.255.255.0");
    Ipv4InterfaceContainer serverInterfaces = ipv4.Assign(serverDevices);

    // ========================================================================
    // Install AQM on Bottleneck Link
    // ========================================================================
    TrafficControlHelper tch;

    if (aqmType == "DropTail")
    {
        // DropTail: use default FIFO with limited queue
        tch.SetRootQueueDisc("ns3::FifoQueueDisc",
                             "MaxSize",
                             QueueSizeValue(QueueSize(QueueSizeUnit::PACKETS, queueSize)));
    }
    else if (aqmType == "RED")
    {
        tch.SetRootQueueDisc("ns3::RedQueueDisc",
                             "MinTh",
                             DoubleValue(5),
                             "MaxTh",
                             DoubleValue(15),
                             "MaxSize",
                             QueueSizeValue(QueueSize(QueueSizeUnit::PACKETS, queueSize)),
                             "LinkBandwidth",
                             DataRateValue(DataRate("5Mbps")),
                             "LinkDelay",
                             TimeValue(MilliSeconds(6)),
                             "MeanPktSize",
                             UintegerValue(tcpPktSize),
                             "QW",
                             DoubleValue(0.002));
    }
    else if (aqmType == "RRED")
    {
        tch.SetRootQueueDisc("ns3::RredQueueDisc",
                             "BloomLevels",
                             UintegerValue(bloomL),
                             "BloomBins",
                             UintegerValue(bloomN),
                             "TStar",
                             DoubleValue(tStar),
                             "AdaptiveTStar",
                             BooleanValue(false),
                             "MinTh",
                             DoubleValue(5),
                             "MaxTh",
                             DoubleValue(15),
                             "MaxSize",
                             QueueSizeValue(QueueSize(QueueSizeUnit::PACKETS, queueSize)),
                             "LinkBandwidth",
                             DataRateValue(DataRate("5Mbps")),
                             "LinkDelay",
                             TimeValue(MilliSeconds(6)),
                             "MeanPktSize",
                             UintegerValue(tcpPktSize),
                             "QW",
                             DoubleValue(0.002));
    }
    else if (aqmType == "ARRED")
    {
        tch.SetRootQueueDisc("ns3::RredQueueDisc",
                             "BloomLevels",
                             UintegerValue(bloomL),
                             "BloomBins",
                             UintegerValue(bloomN),
                             "TStar",
                             DoubleValue(tStar),
                             "AdaptiveTStar",
                             BooleanValue(true),
                             "JacobsonAlpha",
                             DoubleValue(1.0),
                             "JacobsonBeta",
                             DoubleValue(2.0),
                             "TStarMin",
                             DoubleValue(0.001),
                             "TStarMax",
                             DoubleValue(0.05),
                             "MinTh",
                             DoubleValue(5),
                             "MaxTh",
                             DoubleValue(15),
                             "MaxSize",
                             QueueSizeValue(QueueSize(QueueSizeUnit::PACKETS, queueSize)),
                             "LinkBandwidth",
                             DataRateValue(DataRate("5Mbps")),
                             "LinkDelay",
                             TimeValue(MilliSeconds(6)),
                             "MeanPktSize",
                             UintegerValue(tcpPktSize),
                             "QW",
                             DoubleValue(0.002));
    }
    else
    {
        std::cerr << "Unknown AQM type: " << aqmType << std::endl;
        std::cerr << "Use: DropTail, RED, RRED, or ARRED" << std::endl;
        return 1;
    }

    // Uninstall the default queue disc that was auto-installed, then install our AQM
    TrafficControlHelper tchDefault;
    tchDefault.Uninstall(bottleneckDevices.Get(0));

    // Install traffic control on the bottleneck link (R0 egress)
    QueueDiscContainer qdiscs = tch.Install(bottleneckDevices.Get(0));

    // Also set the device queue to small to avoid absorbing drops
    Config::Set("/NodeList/*/DeviceList/*/$ns3::PointToPointNetDevice/TxQueue/MaxSize",
                QueueSizeValue(QueueSize("5p")));

    // ========================================================================
    // Setup Routing
    // ========================================================================
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    // ========================================================================
    // Install TCP Applications (Users 1-30 --> Server)
    // ========================================================================
    uint16_t tcpPort = 9000;
    Ipv4Address serverAddr = serverInterfaces.GetAddress(1);

    ApplicationContainer sinkApps;
    ApplicationContainer senderApps;

    for (uint32_t i = 0; i < nTcpUsers; i++)
    {
        uint16_t port = tcpPort + i;

        // TCP sink on server
        PacketSinkHelper sinkHelper("ns3::TcpSocketFactory",
                                    InetSocketAddress(Ipv4Address::GetAny(), port));
        ApplicationContainer sinkApp = sinkHelper.Install(server.Get(0));
        sinkApp.Start(Seconds(0));
        sinkApp.Stop(Seconds(simTime));
        sinkApps.Add(sinkApp);

        // Connect callback for throughput tracking
        sinkApp.Get(0)->TraceConnectWithoutContext("Rx", MakeCallback(&TcpRxCallback));

        // TCP BulkSend on user node
        BulkSendHelper senderHelper("ns3::TcpSocketFactory", InetSocketAddress(serverAddr, port));
        senderHelper.SetAttribute("MaxBytes", UintegerValue(0)); // Unlimited
        senderHelper.SetAttribute("SendSize", UintegerValue(tcpPktSize));
        ApplicationContainer senderApp = senderHelper.Install(tcpSenders.Get(i));
        senderApp.Start(Seconds(1.0));
        senderApp.Stop(Seconds(simTime - 1.0));
        senderApps.Add(senderApp);
    }

    // ========================================================================
    // Install LDoS Attack Applications (Attackers 1-20)
    // ========================================================================
    // LDoS attack: periodic bursts of UDP packets
    // OnTime = Tb (burst width), OffTime = Ta - Tb (gap between bursts)
    // DataRate during OnTime = Rb / nAttackers (shared burst rate)
    //
    // Total aggregate rate from all attackers during burst = Rb

    uint16_t attackPort = 50000;

    for (uint32_t i = 0; i < nAttackers; i++)
    {
        // Each attacker sends at Rb (the aggregate is Rb * nAttackers in total,
        // but per the paper "Rb of 20 attackers" is the aggregate.
        // So each attacker sends at Rb_each = Rb_aggregate / nAttackers for paper parity.
        // Actually, re-reading the paper: "R_b is set as 0.25Mbps so that the aggregate R_b
        // of 20 attackers is equal to the bottleneck bandwidth of the network (5Mbps)."
        // So each attacker sends at Rb = 0.25Mbps, total = 5Mbps.
        // We keep burstRate as per-attacker rate.

        OnOffHelper attackHelper("ns3::UdpSocketFactory",
                                 InetSocketAddress(serverAddr, attackPort + i));
        attackHelper.SetAttribute("PacketSize", UintegerValue(attackPktSize));
        attackHelper.SetAttribute("DataRate", DataRateValue(DataRate(burstRate)));

        // OnTime = Tb (constant), OffTime = Ta - Tb (constant)
        double offTime = attackPeriod - burstWidth;
        if (offTime < 0)
        {
            offTime = 0;
        }

        std::ostringstream onTimeStr, offTimeStr;
        onTimeStr << "ns3::ConstantRandomVariable[Constant=" << burstWidth << "]";
        offTimeStr << "ns3::ConstantRandomVariable[Constant=" << offTime << "]";

        attackHelper.SetAttribute("OnTime", StringValue(onTimeStr.str()));
        attackHelper.SetAttribute("OffTime", StringValue(offTimeStr.str()));

        ApplicationContainer attackApp = attackHelper.Install(attackers.Get(i));
        attackApp.Start(Seconds(attackStart));
        attackApp.Stop(Seconds(simTime - 1.0));

        // UDP sink on server for attack traffic (to absorb packets)
        PacketSinkHelper attackSinkHelper("ns3::UdpSocketFactory",
                                          InetSocketAddress(Ipv4Address::GetAny(), attackPort + i));
        ApplicationContainer attackSink = attackSinkHelper.Install(server.Get(0));
        attackSink.Start(Seconds(0));
        attackSink.Stop(Seconds(simTime));
    }

    // ========================================================================
    // Setup Throughput Monitoring
    // ========================================================================
    g_throughputFile.open(outputFile.c_str());
    g_throughputFile << "# Time(s)\tTCPThroughput(Mbps)" << std::endl;
    g_throughputFile << "# AQM=" << aqmType << " Ta=" << attackPeriod << " Tb=" << burstWidth
                     << " Rb=" << burstRate << std::endl;

    Simulator::Schedule(Seconds(g_samplingInterval), &SampleThroughput);

    // ========================================================================
    // Install Flow Monitor (optional extra metrics)
    // ========================================================================
    FlowMonitorHelper flowMon;
    Ptr<FlowMonitor> monitor = flowMon.InstallAll();

    // ========================================================================
    // Run Simulation
    // ========================================================================
    std::cout << "\nStarting simulation..." << std::endl;
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();

    // ========================================================================
    // Print Results
    // ========================================================================
    // Queue statistics
    if (qdiscs.GetN() > 0)
    {
        QueueDisc::Stats st = qdiscs.Get(0)->GetStats();
        std::cout << "\n*** Queue Disc Statistics ***" << std::endl;
        std::cout << st << std::endl;
    }

    // Overall TCP throughput
    double totalThroughputMbps = (g_totalTcpRx * 8.0) / (simTime * 1e6);
    std::cout << "\n*** Overall Results ***" << std::endl;
    std::cout << "Total TCP bytes received: " << g_totalTcpRx << std::endl;
    std::cout << "Average TCP throughput:   " << std::fixed << std::setprecision(4)
              << totalThroughputMbps << " Mbps" << std::endl;
    std::cout << "Throughput data saved to: " << outputFile << std::endl;

    g_throughputFile.close();

    Simulator::Destroy();

    std::cout << "\nSimulation complete." << std::endl;
    return 0;
}
